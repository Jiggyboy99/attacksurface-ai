"""Claude API integration for vulnerability triage and executive summary generation."""

import json
import logging
import os
from typing import Any

import anthropic
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

MODEL = "claude-opus-4-7"

TRIAGE_SYSTEM = """You are a senior application security engineer performing vulnerability triage.

Given a vulnerability finding in JSON format, analyze it and return a JSON object with exactly these fields:
- "summary": a concise 2-3 sentence explanation of the vulnerability and its risk
- "severity": your assessed severity ("critical", "high", "medium", "low", or "info")
- "exploitability": one of "high", "medium", "low", or "unknown"
- "remediation": a brief, actionable remediation recommendation (1-2 sentences)

Return ONLY the JSON object. No markdown, no code fences, no extra text."""

SUMMARY_SYSTEM = """You are a CISO-level security analyst writing executive summaries of external attack surface scans.

Given scan data in JSON format, produce a concise professional executive summary (3-5 paragraphs) covering:
1. Overall risk posture and key findings
2. Most critical vulnerabilities requiring immediate attention
3. Asset exposure and attack surface breadth
4. Prioritized remediation recommendations

Write in plain prose suitable for a technical executive audience. No markdown headers or bullet points."""

_client: anthropic.AsyncAnthropic | None = None


def _get_client() -> anthropic.AsyncAnthropic:
    """Return a shared async Anthropic client, initialized lazily."""
    global _client
    if _client is None:
        api_key = os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY environment variable not set")
        _client = anthropic.AsyncAnthropic(api_key=api_key)
    return _client


async def triage_vulnerability(vuln: dict[str, Any]) -> dict[str, str]:
    """Analyze a single vulnerability finding and return AI triage results.

    Returns a dict with keys: summary, severity, exploitability, remediation.
    Falls back to safe defaults if the API call or JSON parsing fails.
    """
    try:
        client = _get_client()
        response = await client.messages.create(
            model=MODEL,
            max_tokens=512,
            thinking={"type": "adaptive"},
            system=[{
                "type": "text",
                "text": TRIAGE_SYSTEM,
                "cache_control": {"type": "ephemeral"},
            }],
            messages=[{"role": "user", "content": json.dumps(vuln, indent=2)}],
        )
        raw = next((b.text for b in response.content if b.type == "text"), "{}")
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            logger.warning("Triage response was not valid JSON; storing raw text")
            return {
                "summary": raw,
                "severity": vuln.get("severity", "unknown"),
                "exploitability": "unknown",
                "remediation": "Review manually.",
            }
    except Exception as exc:
        logger.error("Vulnerability triage failed: %s", exc)
        return {
            "summary": f"AI triage unavailable: {exc}",
            "severity": vuln.get("severity", "unknown"),
            "exploitability": "unknown",
            "remediation": "Review manually.",
        }


async def generate_executive_summary(scan_data: dict[str, Any]) -> str:
    """Generate an executive-level summary of the full scan results.

    Returns a plain-prose summary string. Never raises — returns an error
    message string on failure so callers don't have to guard against exceptions.
    """
    try:
        client = _get_client()
        response = await client.messages.create(
            model=MODEL,
            max_tokens=1024,
            thinking={"type": "adaptive"},
            system=[{
                "type": "text",
                "text": SUMMARY_SYSTEM,
                "cache_control": {"type": "ephemeral"},
            }],
            messages=[{"role": "user", "content": json.dumps(scan_data, indent=2)}],
        )
        return next((b.text for b in response.content if b.type == "text"), "Summary unavailable.")
    except Exception as exc:
        logger.error("Executive summary generation failed: %s", exc)
        return f"Executive summary unavailable: {exc}"
