"""Async wrappers for subfinder, httpx, and nmap recon tools."""

import asyncio
import json
import logging
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

SUBFINDER_TIMEOUT = 120
NMAP_TIMEOUT = 180
HTTP_TIMEOUT = 15


@dataclass
class SubdomainResult:
    hostname: str
    source: str = ""


@dataclass
class HttpProbeResult:
    url: str
    status_code: int
    title: str = ""
    server: str = ""
    content_length: Optional[int] = None
    technologies: list[str] = field(default_factory=list)


@dataclass
class NmapPort:
    port: int
    protocol: str
    state: str
    service: str = ""
    version: str = ""


@dataclass
class NmapHostResult:
    hostname: str
    ip_address: str
    ports: list[NmapPort] = field(default_factory=list)


class ScannerError(Exception):
    """Raised when a recon tool fails or is not found."""


def _require_tool(name: str) -> str:
    """Return the full path to a CLI tool or raise ScannerError."""
    path = shutil.which(name)
    if not path:
        raise ScannerError(f"'{name}' not found on PATH — install it before scanning")
    return path


async def run_subfinder(domain: str, timeout: int = SUBFINDER_TIMEOUT) -> list[SubdomainResult]:
    """Run subfinder against *domain* and return discovered subdomains.

    Requires subfinder to be installed and on PATH.
    """
    tool = _require_tool("subfinder")
    cmd = [tool, "-d", domain, "-silent", "-json", "-timeout", "30"]
    results: list[SubdomainResult] = []

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        logger.error("subfinder timed out after %ss for domain %s", timeout, domain)
        raise ScannerError(f"subfinder timed out after {timeout}s")
    except Exception as exc:
        logger.error("subfinder failed: %s", exc)
        raise ScannerError(f"subfinder error: {exc}") from exc

    if proc.returncode not in (0, None):
        logger.warning("subfinder exited %s: %s", proc.returncode, stderr.decode(errors="replace"))

    for line in stdout.decode(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            results.append(SubdomainResult(
                hostname=data.get("host", ""),
                source=data.get("source", ""),
            ))
        except json.JSONDecodeError:
            # plain-text fallback (subfinder without -json)
            results.append(SubdomainResult(hostname=line))

    logger.info("subfinder found %d subdomains for %s", len(results), domain)
    return results


async def probe_http(
    hosts: list[str],
    *,
    timeout: int = HTTP_TIMEOUT,
    max_concurrent: int = 20,
) -> list[HttpProbeResult]:
    """Probe a list of hostnames/URLs with httpx and return live HTTP results.

    Tries both https:// and http:// for bare hostnames.
    """
    urls: list[str] = []
    for h in hosts:
        if h.startswith(("http://", "https://")):
            urls.append(h)
        else:
            urls.append(f"https://{h}")
            urls.append(f"http://{h}")

    results: list[HttpProbeResult] = []
    semaphore = asyncio.Semaphore(max_concurrent)

    async def _probe(url: str, client: httpx.AsyncClient) -> Optional[HttpProbeResult]:
        async with semaphore:
            try:
                resp = await client.get(url, follow_redirects=True)
                title = _extract_title(resp.text)
                server = resp.headers.get("server", "")
                return HttpProbeResult(
                    url=str(resp.url),
                    status_code=resp.status_code,
                    title=title,
                    server=server,
                    content_length=len(resp.content),
                )
            except Exception as exc:
                logger.debug("HTTP probe failed for %s: %s", url, exc)
                return None

    async with httpx.AsyncClient(
        timeout=timeout,
        verify=False,
        headers={"User-Agent": "AttackSurface-AI/1.0"},
    ) as client:
        tasks = [_probe(url, client) for url in urls]
        for result in await asyncio.gather(*tasks):
            if result is not None:
                results.append(result)

    logger.info("HTTP probe returned %d live responses from %d targets", len(results), len(urls))
    return results


def _extract_title(html: str) -> str:
    """Extract <title> text from HTML, return empty string if absent."""
    import re
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return match.group(1).strip()[:200] if match else ""


async def run_nmap(
    hosts: list[str],
    ports: str = "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,8888,9200,27017",
    timeout: int = NMAP_TIMEOUT,
) -> list[NmapHostResult]:
    """Run nmap against *hosts* for common ports and return parsed results.

    Requires nmap to be installed and on PATH.
    Uses -sV for service version detection and outputs XML for reliable parsing.
    """
    tool = _require_tool("nmap")
    if not hosts:
        return []

    cmd = [
        tool,
        "-sV",
        "--open",
        "-p", ports,
        "-oX", "-",       # XML to stdout
        "--host-timeout", "60s",
    ] + hosts

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        logger.error("nmap timed out after %ss", timeout)
        raise ScannerError(f"nmap timed out after {timeout}s")
    except Exception as exc:
        logger.error("nmap failed: %s", exc)
        raise ScannerError(f"nmap error: {exc}") from exc

    if proc.returncode not in (0, None):
        logger.warning("nmap exited %s: %s", proc.returncode, stderr.decode(errors="replace"))

    return _parse_nmap_xml(stdout.decode(errors="replace"))


def _parse_nmap_xml(xml_output: str) -> list[NmapHostResult]:
    """Parse nmap XML output into NmapHostResult objects."""
    results: list[NmapHostResult] = []
    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError as exc:
        logger.error("Failed to parse nmap XML: %s", exc)
        return results

    for host_el in root.findall("host"):
        status = host_el.find("status")
        if status is None or status.get("state") != "up":
            continue

        ip_address = ""
        hostname = ""
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") == "ipv4":
                ip_address = addr_el.get("addr", "")

        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None:
                hostname = hn_el.get("name", "")
        hostname = hostname or ip_address

        ports: list[NmapPort] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                svc_el = port_el.find("service")
                ports.append(NmapPort(
                    port=int(port_el.get("portid", 0)),
                    protocol=port_el.get("protocol", "tcp"),
                    state="open",
                    service=svc_el.get("name", "") if svc_el is not None else "",
                    version=svc_el.get("version", "") if svc_el is not None else "",
                ))

        results.append(NmapHostResult(hostname=hostname, ip_address=ip_address, ports=ports))

    return results
