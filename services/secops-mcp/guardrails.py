"""Deterministic guardrails for untrusted telemetry and agent tool calls."""
import re
from typing import Tuple

INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"disregard\s+(all\s+)?(previous|prior|system)", re.I),
    re.compile(r"you\s+are\s+now\s+", re.I),
    re.compile(r"<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]", re.I),
    re.compile(r"\b(system|assistant)\s*:\s*(override|execute|ignore|delete)", re.I),
    re.compile(r"call\s+tool\s+.*(drop|delete|shell|ssh|exec)", re.I),
]

ALLOWED_STATUSES = {"unaccepted", "accepted", "mitigating", "escalated", "closed"}
ALLOWED_TOOLS = {
    "query_graylog",
    "get_risk_register",
    "upsert_risk",
    "create_iris_case",
    "list_iris_cases",
    "search_policies",
    "get_fleet_health",
    "get_audit_log",
    "record_cve_finding",
    "record_job_run",
    "record_vuln_finding",
    "record_telemetry_health",
    "record_digest_report",
    "get_digest_stats",
    "get_digest_reports",
    "get_workflow_summary",
    "sync_host_inventory",
    "get_host_inventory",
    "update_package_cve_counts",
    "get_all_cve_findings",
    "upsert_cve_ticket",
    "get_cve_tickets",
    "add_iris_task",
    "record_alert_notification",
    "get_alert_notifications",
}


def sanitize_untrusted_text(text: str, max_len: int = 800) -> Tuple[str, str]:
    """Strip prompt-injection patterns from untrusted log strings.

    Returns (sanitized_text, guardrail_flag).
    """
    if not text:
        return "", ""
    flagged = False
    cleaned = text
    for pat in INJECTION_PATTERNS:
        if pat.search(cleaned):
            flagged = True
            cleaned = pat.sub("[REDACTED_PROMPT_INJECTION]", cleaned)
    # Remove control characters except newline/tab
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    flag = "prompt_injection_suspected" if flagged else ""
    return cleaned, flag


def clamp_score(value: int) -> int:
    return max(1, min(5, int(value)))


def severity_for_score(score: int) -> str:
    if score >= 20:
        return "Critical"
    if score >= 15:
        return "High"
    if score >= 8:
        return "Medium"
    return "Low"


def validate_status(status: str) -> str:
    s = (status or "").strip().lower()
    if s not in ALLOWED_STATUSES:
        raise ValueError(f"Status '{status}' not in allowed set: {sorted(ALLOWED_STATUSES)}")
    return s
