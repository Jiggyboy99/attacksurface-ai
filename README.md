# AttackSurface AI

An automated external attack surface management (EASM) tool that combines industry-standard recon utilities with Claude AI to discover, enumerate, and triage vulnerabilities across a target domain — then distils everything into a plain-English executive summary.

---

## What It Does

1. **Subdomain enumeration** — discovers all subdomains of a target domain using subfinder
2. **HTTP probing** — identifies live web services, status codes, server banners, and page titles
3. **Port scanning** — detects open ports and running services across the attack surface via nmap
4. **Vulnerability scanning** — runs nuclei templates against all live targets to surface known CVEs and misconfigurations
5. **AI triage** — sends each finding to Claude, which assesses severity, exploitability, and provides a prioritised remediation recommendation
6. **Executive summary** — generates a CISO-ready prose summary of the full scan results with an overall risk score (0–10)

All steps run as a background pipeline; the API returns immediately with a scan ID that can be polled for status and results.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                          Client / n8n                            │
│                    (REST API consumer)                           │
└─────────────────────────────┬────────────────────────────────────┘
                              │ POST /scan
                              ▼
┌──────────────────────────────────────────────────────────────────┐
│                    FastAPI  (main.py)                            │
│                                                                  │
│   POST /scan ──► background task ──► run_full_scan()            │
│   GET  /scan/{id}       GET /results/{id}       GET /scans       │
└───────┬───────────────────────────────────────────┬─────────────┘
        │                                           │
        ▼  recon pipeline                           ▼  AI layer
┌───────────────────┐                   ┌───────────────────────┐
│   scanner.py      │                   │    ai_agent.py        │
│                   │                   │                       │
│  subfinder        │                   │  triage_vulnerability │
│    └─ subdomains  │                   │  generate_exec_summary│
│  httpx probe      │                   │                       │
│    └─ live URLs   │                   │  Model: claude-opus   │
│  nmap -sV         │                   │  Extended thinking    │
│    └─ open ports  │                   └─────────┬─────────────┘
└────────┬──────────┘                             │
         │                                        │
         ▼  vuln scan                             │
┌───────────────────┐                             │
│  vuln_scanner.py  │                             │
│                   │                             │
│  nuclei -severity │                             │
│  low,med,high,crit│                             │
└────────┬──────────┘                             │
         │                                        │
         └──────────────────┬─────────────────────┘
                            ▼
              ┌─────────────────────────┐
              │   SQLite  (database.py) │
              │                         │
              │   scans                 │
              │   assets                │
              │   vulnerabilities       │
              └─────────────────────────┘
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3.11 |
| Web framework | FastAPI 0.136 |
| ASGI server | Uvicorn |
| Database | SQLite via SQLAlchemy 2.0 |
| HTTP client | httpx (async) |
| Subdomain discovery | subfinder (CLI) |
| Port scanner | nmap (CLI) |
| Vulnerability scanner | nuclei (CLI) |
| AI / LLM | Anthropic Claude (`claude-opus-4-7`) |
| Workflow orchestration | n8n |
| Containerisation | Docker Compose |
| Config management | python-dotenv |

---

## Prerequisites

- Python 3.11+
- [subfinder](https://github.com/projectdiscovery/subfinder) on PATH
- [nmap](https://nmap.org/download.html) on PATH
- [nuclei](https://github.com/projectdiscovery/nuclei) on PATH (with templates updated)
- An Anthropic API key

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/yourusername/attacksurface-ai.git
cd attacksurface-ai
```

### 2. Create and activate a virtual environment

```bash
python -m venv backend/venv

# Linux / macOS
source backend/venv/bin/activate

# Windows (PowerShell)
backend\venv\Scripts\Activate.ps1
```

### 3. Install Python dependencies

```bash
pip install -r backend/requirements.txt
```

### 4. Configure environment variables

```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env`:

```env
ANTHROPIC_API_KEY=sk-ant-...
```

### 5. Install recon tools

```bash
# subfinder
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# nuclei (update templates after install)
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates

# nmap  — download from https://nmap.org/download.html
# or on Debian/Ubuntu:
sudo apt install nmap
```

### 6. Start the API server

```bash
cd backend
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

The API is now available at `http://localhost:8000`.

### Docker Compose (alternative)

```bash
docker compose up --build
```

---

## Usage

### Start a scan

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```

Response:

```json
{
  "scan_id": "3fa85f64-...",
  "domain": "example.com",
  "status": "pending",
  "message": "Scan started for example.com"
}
```

### Poll scan status

```bash
curl http://localhost:8000/scan/3fa85f64-...
```

Response:

```json
{
  "scan_id": "3fa85f64-...",
  "domain": "example.com",
  "status": "completed",
  "risk_score": 6.1,
  "created_at": "2026-05-14T10:00:00",
  "completed_at": "2026-05-14T10:04:32"
}
```

### Retrieve full results

```bash
curl http://localhost:8000/results/3fa85f64-...
```

Returns:
- `scan` — id, domain, status, risk score, AI executive summary
- `assets` — all discovered hostnames, IPs, ports, and services
- `vulnerabilities` — every nuclei finding enriched with an AI-generated summary, severity assessment, exploitability rating, and remediation advice

### List all scans

```bash
curl http://localhost:8000/scans
```

### Interactive API docs

Visit `http://localhost:8000/docs` for the auto-generated Swagger UI.

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Health check |
| `POST` | `/scan` | Start a new domain scan |
| `GET` | `/scan/{scan_id}` | Get scan status and metadata |
| `GET` | `/results/{scan_id}` | Get full results (assets + vulnerabilities + summary) |
| `GET` | `/scans` | List all scans |

---

## Scan Pipeline Details

| Stage | Tool | Timeout |
|---|---|---|
| Subdomain enumeration | subfinder | 120 s |
| HTTP probing | httpx (async, 20 concurrent) | 15 s per host |
| Port scanning | nmap -sV | 180 s |
| Vulnerability scanning | nuclei | 300 s |
| AI triage (per finding) | Claude API | — |
| Executive summary | Claude API | — |

If a recon tool is not installed, that stage is skipped gracefully and the pipeline continues with what is available.

---

## Risk Scoring

Each vulnerability severity contributes to the scan's overall risk score (capped at 10.0):

| Severity | Weight |
|---|---|
| Critical | 3.0 |
| High | 1.5 |
| Medium | 0.5 |
| Low | 0.1 |

---

## Screenshots

> _Screenshots will be added here after UI development._

| Dashboard | Scan Results | Executive Summary |
|---|---|---|
| _placeholder_ | _placeholder_ | _placeholder_ |

---

## Project Structure

```
attacksurface-ai/
├── backend/
│   ├── main.py          # FastAPI app, routes, background scan pipeline
│   ├── scanner.py       # subfinder, httpx, nmap wrappers
│   ├── vuln_scanner.py  # nuclei wrapper
│   ├── ai_agent.py      # Claude API — triage and executive summary
│   ├── models.py        # SQLAlchemy models (Scan, Asset, Vulnerability)
│   ├── database.py      # DB session and init
│   ├── requirements.txt
│   └── .env             # API keys (not committed)
├── docker-compose.yml
└── README.md
```

---

## Built With

This project was built as part of the **CSN Modern Cybersecurity with AI Bootcamp 2026**.

---

## Author

**Oluwatobiloba Akinloye**
- Email: akinloyetobi13@gmail.com
- GitHub: [@akinloyetobi](https://github.com/akinloyetobi)

---

## License

This project is intended for authorised security testing and educational use only. Always obtain written permission before scanning systems you do not own.
