from contextlib import asynccontextmanager
import logging
import uuid
from datetime import datetime

from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import SessionLocal, get_db, init_db
from models import Scan, Asset, Vulnerability
import scanner as recon
import vuln_scanner
import ai_agent

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize the database on startup."""
    init_db()
    yield


app = FastAPI(title="AttackSurface AI", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    domain: str


class ScanResponse(BaseModel):
    scan_id: str
    domain: str
    status: str
    message: str


# ---------------------------------------------------------------------------
# Background pipeline
# ---------------------------------------------------------------------------

async def run_full_scan(scan_id: str, domain: str) -> None:
    """Full recon → vuln scan → AI triage pipeline executed as a background task.

    Creates its own DB session because the request session is already closed
    by the time this runs.
    """
    db: Session = SessionLocal()
    try:
        _set_status(db, scan_id, "running")

        # --- 1. Subdomain enumeration ---
        try:
            subdomain_results = await recon.run_subfinder(domain)
        except recon.ScannerError as exc:
            logger.warning("subfinder unavailable, falling back to root domain: %s", exc)
            subdomain_results = [recon.SubdomainResult(hostname=domain)]

        hostnames = list({r.hostname for r in subdomain_results if r.hostname})
        if not hostnames:
            hostnames = [domain]

        # --- 2. HTTP probing ---
        try:
            http_results = await recon.probe_http(hostnames)
        except Exception as exc:
            logger.warning("HTTP probing failed: %s", exc)
            http_results = []

        live_urls = [r.url for r in http_results]

        # --- 3. Port scan ---
        try:
            nmap_results = await recon.run_nmap(hostnames)
        except recon.ScannerError as exc:
            logger.warning("nmap unavailable: %s", exc)
            nmap_results = []

        # --- 4. Persist assets ---
        asset_map: dict[str, Asset] = {}  # hostname → Asset

        for http_r in http_results:
            from urllib.parse import urlparse
            hostname = urlparse(http_r.url).hostname or http_r.url
            asset = Asset(
                id=str(uuid.uuid4()),
                scan_id=scan_id,
                hostname=hostname,
                service=f"http:{http_r.status_code}",
                technology=http_r.server or None,
            )
            db.add(asset)
            asset_map[hostname] = asset

        for nmap_r in nmap_results:
            key = nmap_r.hostname or nmap_r.ip_address
            if key not in asset_map:
                asset = Asset(
                    id=str(uuid.uuid4()),
                    scan_id=scan_id,
                    hostname=key,
                    ip_address=nmap_r.ip_address or None,
                )
                db.add(asset)
                asset_map[key] = asset
            else:
                existing = asset_map[key]
                if not existing.ip_address:
                    existing.ip_address = nmap_r.ip_address or None

            for port in nmap_r.ports:
                port_asset = Asset(
                    id=str(uuid.uuid4()),
                    scan_id=scan_id,
                    hostname=key,
                    ip_address=nmap_r.ip_address or None,
                    port=port.port,
                    service=f"{port.service} {port.version}".strip() or None,
                )
                db.add(port_asset)

        db.commit()

        # --- 5. Nuclei vulnerability scan ---
        scan_targets = live_urls if live_urls else hostnames
        try:
            findings = await vuln_scanner.run_nuclei(scan_targets)
        except vuln_scanner.NucleiError as exc:
            logger.warning("nuclei unavailable: %s", exc)
            findings = []

        # --- 6. AI triage + persist vulnerabilities ---
        severity_weights = {"critical": 3.0, "high": 1.5, "medium": 0.5, "low": 0.1}
        risk_accumulator = 0.0
        all_vuln_dicts: list[dict] = []

        default_asset_id = next(iter(asset_map.values())).id if asset_map else None

        for finding in findings:
            from urllib.parse import urlparse
            matched_host = urlparse(finding.matched_at).hostname or finding.host
            asset = asset_map.get(matched_host) or asset_map.get(finding.host)
            asset_id = asset.id if asset else default_asset_id
            if not asset_id:
                # create a placeholder asset
                placeholder = Asset(
                    id=str(uuid.uuid4()),
                    scan_id=scan_id,
                    hostname=finding.host or "unknown",
                )
                db.add(placeholder)
                db.commit()
                db.refresh(placeholder)
                asset_id = placeholder.id

            vuln_dict = {
                "template_id": finding.template_id,
                "name": finding.name,
                "severity": finding.severity,
                "host": finding.host,
                "matched_at": finding.matched_at,
                "description": finding.description,
                "tags": finding.tags,
            }

            triage = await ai_agent.triage_vulnerability(vuln_dict)

            vuln = Vulnerability(
                id=str(uuid.uuid4()),
                asset_id=asset_id,
                scan_id=scan_id,
                title=finding.name,
                severity=triage.get("severity", finding.severity),
                endpoint=finding.matched_at or None,
                description=finding.description or None,
                ai_summary=triage.get("summary"),
                raw_output=str(finding.raw),
            )
            db.add(vuln)
            risk_accumulator += severity_weights.get(finding.severity, 0.0)
            all_vuln_dicts.append(vuln_dict)

        db.commit()

        # --- 7. Executive summary ---
        scan_summary_data = {
            "domain": domain,
            "subdomains_found": len(hostnames),
            "live_http_targets": len(http_results),
            "open_ports": sum(len(n.ports) for n in nmap_results),
            "vulnerabilities": all_vuln_dicts,
        }
        exec_summary = await ai_agent.generate_executive_summary(scan_summary_data)

        # --- 8. Finalise scan record ---
        risk_score = round(min(10.0, risk_accumulator), 1)
        scan_record = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan_record:
            scan_record.status = "completed"
            scan_record.completed_at = datetime.utcnow()
            scan_record.risk_score = risk_score
            scan_record.executive_summary = exec_summary
        db.commit()
        logger.info("Scan %s completed. Risk score: %s", scan_id, risk_score)

    except Exception as exc:
        logger.exception("Scan %s failed: %s", scan_id, exc)
        _set_status(db, scan_id, "failed")
    finally:
        db.close()


def _set_status(db: Session, scan_id: str, status: str) -> None:
    """Update scan status without raising."""
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = status
            db.commit()
    except Exception as exc:
        logger.error("Failed to update scan status: %s", exc)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/")
async def root():
    """Health check endpoint."""
    return {"message": "AttackSurface AI is running", "version": "1.0.0"}


@app.post("/scan", response_model=ScanResponse)
async def start_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Create a new scan record and enqueue it for background processing."""
    scan = Scan(
        id=str(uuid.uuid4()),
        domain=request.domain,
        status="pending",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(run_full_scan, scan.id, scan.domain)

    return ScanResponse(
        scan_id=scan.id,
        domain=scan.domain,
        status=scan.status,
        message=f"Scan started for {request.domain}",
    )


@app.get("/scan/{scan_id}")
async def get_scan_status(scan_id: str, db: Session = Depends(get_db)):
    """Return current status and metadata for a scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "scan_id": scan.id,
        "domain": scan.domain,
        "status": scan.status,
        "risk_score": scan.risk_score,
        "created_at": scan.created_at,
        "completed_at": scan.completed_at,
    }


@app.get("/results/{scan_id}")
async def get_results(scan_id: str, db: Session = Depends(get_db)):
    """Return full scan results including assets, vulnerabilities, and executive summary."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    assets = db.query(Asset).filter(Asset.scan_id == scan_id).all()
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()

    return {
        "scan": {
            "id": scan.id,
            "domain": scan.domain,
            "status": scan.status,
            "risk_score": scan.risk_score,
            "executive_summary": scan.executive_summary,
        },
        "assets": [
            {
                "id": a.id,
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "port": a.port,
                "service": a.service,
                "severity": a.severity,
            }
            for a in assets
        ],
        "vulnerabilities": [
            {
                "id": v.id,
                "asset_id": v.asset_id,
                "title": v.title,
                "severity": v.severity,
                "endpoint": v.endpoint,
                "description": v.description,
                "ai_summary": v.ai_summary,
            }
            for v in vulns
        ],
    }


@app.get("/scans")
async def list_scans(db: Session = Depends(get_db)):
    """Return all scans ordered by creation time descending."""
    scans = db.query(Scan).order_by(Scan.created_at.desc()).all()
    return [
        {"id": s.id, "domain": s.domain, "status": s.status, "created_at": s.created_at}
        for s in scans
    ]
