"""Async wrapper for nuclei vulnerability scanner."""

import asyncio
import json
import logging
import shutil
import tempfile
import os
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

NUCLEI_TIMEOUT = 300


@dataclass
class NucleiFinding:
    template_id: str
    name: str
    severity: str
    host: str
    matched_at: str = ""
    description: str = ""
    tags: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)


class NucleiError(Exception):
    """Raised when nuclei fails or is not found."""


def _require_tool(name: str) -> str:
    """Return the full path to a CLI tool or raise NucleiError."""
    path = shutil.which(name)
    if not path:
        raise NucleiError(f"'{name}' not found on PATH — install it before scanning")
    return path


async def run_nuclei(
    targets: list[str],
    severity: str = "low,medium,high,critical",
    timeout: int = NUCLEI_TIMEOUT,
) -> list[NucleiFinding]:
    """Run nuclei against *targets* and return parsed findings.

    Writes targets to a temporary file and passes it via -l to nuclei.
    Requires nuclei to be installed and on PATH.
    """
    if not targets:
        return []

    tool = _require_tool("nuclei")

    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tmp:
            tmp.write("\n".join(targets))
            tmp_path = tmp.name

        cmd = [
            tool,
            "-l", tmp_path,
            "-severity", severity,
            "-json",
            "-silent",
            "-timeout", "10",
            "-retries", "1",
        ]

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            logger.error("nuclei timed out after %ss", timeout)
            raise NucleiError(f"nuclei timed out after {timeout}s")
        except Exception as exc:
            logger.error("nuclei failed: %s", exc)
            raise NucleiError(f"nuclei error: {exc}") from exc

        if proc.returncode not in (0, None):
            logger.warning("nuclei exited %s: %s", proc.returncode, stderr.decode(errors="replace"))

        findings = _parse_nuclei_output(stdout.decode(errors="replace"))
        logger.info("nuclei found %d findings against %d targets", len(findings), len(targets))
        return findings
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _parse_nuclei_output(output: str) -> list[NucleiFinding]:
    """Parse nuclei JSONL output into NucleiFinding objects."""
    findings: list[NucleiFinding] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            logger.debug("Skipping non-JSON nuclei line: %s", line[:80])
            continue

        info = data.get("info", {})
        findings.append(NucleiFinding(
            template_id=data.get("template-id", ""),
            name=info.get("name", data.get("template-id", "Unknown")),
            severity=info.get("severity", "unknown").lower(),
            host=data.get("host", ""),
            matched_at=data.get("matched-at", ""),
            description=info.get("description", ""),
            tags=info.get("tags", []) if isinstance(info.get("tags"), list) else [],
            raw=data,
        ))
    return findings
