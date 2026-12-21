"""Guardrailed MCP & REST tool gateway for the autonomous SecOps agent."""
import hmac
import os
import urllib.parse
from datetime import date, datetime
from typing import Any, Dict, List, Optional

import httpx
import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from psycopg.rows import dict_row

from guardrails import (
    ALLOWED_TOOLS,
    clamp_score,
    sanitize_untrusted_text,
    severity_for_score,
    validate_status,
)
from iris_client import IrisClient

app = FastAPI(title="secops-mcp", docs_url=None, redoc_url=None, openapi_url=None)

MCP_API_TOKEN = os.environ.get("MCP_API_TOKEN", "").strip()
RAGD_API_TOKEN = os.environ.get("RAGD_API_TOKEN", "").strip()
ALLOWED_URL_HOSTS = {
    "nvd.nist.gov",
    "osv.dev",
    "www.cisa.gov",
    "access.redhat.com",
    "ubuntu.com",
    "msrc.microsoft.com",
    "api.msrc.microsoft.com",
    "iris.lab.rpc-cyberflight.com",
}


def validate_safe_url(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    parsed = urllib.parse.urlparse(val)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=400, detail="URL must use http/https with a valid host")
    iris_host = urllib.parse.urlparse(os.environ.get("IRIS_URL", "")).hostname
    host = parsed.hostname.lower()
    if host in ALLOWED_URL_HOSTS or (iris_host and host == iris_host.lower()) or host.endswith(".lab.rpc-cyberflight.com"):
        return val
    raise HTTPException(status_code=400, detail=f"URL host '{host}' not in allowlist")


@app.middleware("http")
async def require_mcp_token(request: Request, call_next):
    if request.url.path == "/health":
        return await call_next(request)
    if MCP_API_TOKEN:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:].strip(), MCP_API_TOKEN):
            return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
    return await call_next(request)

PG_DSN = (
    f"host={os.environ.get('RISK_DB_HOST', 'postgres-risk')} "
    f"port={os.environ.get('RISK_DB_PORT', '5432')} "
    f"dbname={os.environ.get('RISK_DB_NAME', 'risk_register')} "
    f"user={os.environ.get('RISK_DB_USER', 'mcp_writer')} "
    f"password={os.environ.get('RISK_DB_PASSWORD', '')}"
)
GRAYLOG_INTERNAL_URL = os.environ.get("GRAYLOG_INTERNAL_URL", "http://graylog:9000").rstrip("/")
GRAYLOG_EXTERNAL_URI = os.environ.get("GRAYLOG_EXTERNAL_URI", "http://192.0.2.10:9000").rstrip("/")
GRAYLOG_USER = os.environ.get("GRAYLOG_MCP_USERNAME") or os.environ.get("GRAYLOG_ROOT_USERNAME", "admin")
GRAYLOG_PASS = os.environ.get("GRAYLOG_MCP_PASSWORD") or os.environ.get("GRAYLOG_ROOT_PASSWORD", "")
PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
RAGD_URL = os.environ.get("RAGD_URL", "http://secops-ragd:8200").rstrip("/")

iris = IrisClient()


def audit(caller: str, tool_name: str, decision: str, flag: str, args_summary: str, result_summary: str) -> None:
    try:
        with psycopg.connect(PG_DSN, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO agent_audit_log
                        (caller, tool_name, guardrail_decision, guardrail_flag, args_summary, result_summary)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (caller[:64], tool_name[:64], decision, flag[:128], args_summary[:500], result_summary[:500]),
                )
    except Exception as e:
        print(f"audit log warning: {e}", flush=True)


class GraylogQueryRequest(BaseModel):
    query: str = "*"
    range_seconds: int = 300
    limit: int = 25
    caller: str = "secops-agent"


class UpsertRiskRequest(BaseModel):
    risk_id: str
    asset_hostname: str
    title: str
    category: str = "Active Threat"
    inherent_likelihood: int = Field(default=4, ge=1, le=5)
    inherent_impact: int = Field(default=4, ge=1, le=5)
    residual_likelihood: int = Field(default=4, ge=1, le=5)
    residual_impact: int = Field(default=4, ge=1, le=5)
    status: str = "escalated"
    policy_ref: str = ""
    compensating_controls: str = ""
    acceptance_owner: str = ""
    acceptance_expiry: Optional[date] = None
    graylog_query: str = ""
    iris_case_id: str = ""
    iris_case_url: str = ""
    evidence_summary: str = ""
    caller: str = "secops-agent"


class CreateCaseRequest(BaseModel):
    title: str
    description: str
    soc_id: str
    severity: str = "High"
    asset_hostname: str = ""
    policy_ref: str = ""
    rule_id: str = ""
    risk_id: str = ""
    alert_key: str = ""
    graylog_message_id: str = ""
    classification_id: int = 14
    case_tags: str = ""
    state_id: int = 3
    raw_description: bool = False
    caller: str = "secops-agent"


class SearchPoliciesRequest(BaseModel):
    query: str
    top_k: int = 4
    caller: str = "secops-agent"


class McpCallRequest(BaseModel):
    name: str
    arguments: Dict[str, Any] = {}
    caller: str = "hermes-mcp"


class RecordCveRequest(BaseModel):
    cve_id: str
    source_feed: str
    asset_hostname: str
    component: str
    severity: str = "High"
    cvss_score: Optional[float] = None
    in_cisa_kev: bool = False
    policy_ref: str = ""
    risk_posture: str = "unaccepted"
    summary: str
    advisory_url: str = ""
    caller: str = "cyberflight-workflow"


class RecordJobRequest(BaseModel):
    job_name: str
    cadence: str
    status: str = "ok"
    items_checked: int = 0
    findings_count: int = 0
    summary: str = ""
    caller: str = "cyberflight-workflow"


class RecordVulnFindingRequest(BaseModel):
    asset_hostname: str
    scanner: str = "nuclei+safe-probe"
    template_id: str
    target_endpoint: str
    severity: str = "Medium"
    title: str
    policy_ref: str = ""
    risk_posture: str = "unaccepted"
    evidence: str = ""
    remediation: str = ""
    caller: str = "cyberflight-workflow"


class RecordTelemetryHealthRequest(BaseModel):
    asset_hostname: str
    prometheus_status: str = "UNKNOWN"
    graylog_msg_count_24h: int = 0
    last_log_timestamp: Optional[datetime] = None
    status: str = "degraded"
    notes: str = ""
    caller: str = "cyberflight-workflow"


class RecordDigestReportRequest(BaseModel):
    period_label: str
    open_risks: int = 0
    open_critical: int = 0
    open_high: int = 0
    accepted_risks: int = 0
    avg_inherent_score: Optional[float] = None
    avg_residual_score: Optional[float] = None
    iris_open_cases: int = 0
    iris_closed_cases: int = 0
    total_cves: int = 0
    kev_matches: int = 0
    vuln_findings_count: int = 0
    audit_total_calls: int = 0
    audit_sanitized_calls: int = 0
    audit_blocked_calls: int = 0
    executive_summary: str = ""
    report_markdown: str = ""
    caller: str = "cyberflight-workflow"


class SyncHostInventoryRequest(BaseModel):
    asset_hostname: str
    os_name: str = ""
    processes: List[Dict[str, Any]] = []
    packages: List[Dict[str, Any]] = []
    caller: str = "cyberflight-workflow"


class PackageCveCountItem(BaseModel):
    asset_hostname: str
    package_name: str
    ecosystem: str = ""
    matched_cves: int = 0
    highest_severity: str = ""


class UpdatePackageCveCountsRequest(BaseModel):
    items: List[PackageCveCountItem] = []
    caller: str = "cyberflight-workflow"


class UpsertCveTicketRequest(BaseModel):
    cve_id: str
    iris_case_id: str = ""
    iris_case_url: str = ""
    soc_id: str = ""
    raw_severity: str = "High"
    effective_severity: str = "High"
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    cwe: str = ""
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    in_cisa_kev: bool = False
    impacted_hosts: str = ""
    impacted_host_count: int = 0
    running_exposure: bool = False
    listening_exposure: bool = False
    policy_refs: str = ""
    sla_triage_hours: int = 72
    sla_remediate_hours: int = 336
    opened_at: Optional[datetime] = None
    triage_due_at: Optional[datetime] = None
    remediate_due_at: Optional[datetime] = None
    sla_status: str = "on_track"
    iris_state: str = "Open"
    evaluation_summary: str = ""
    ticket_markdown: str = ""
    last_notified_at: Optional[datetime] = None
    caller: str = "cyberflight-workflow"


class AddIrisTaskRequest(BaseModel):
    case_id: str
    title: str
    description: str
    tags: str = ""
    status_id: int = 1
    caller: str = "cyberflight-workflow"


class RecordAlertNotificationRequest(BaseModel):
    channel: str = "email"
    recipient: str
    severity: str = "High"
    category: str = "cve_ticket"
    subject: str
    status: str = "queued_no_smtp_creds"
    related_cve_id: str = ""
    iris_case_id: str = ""
    detail: str = ""
    caller: str = "cyberflight-workflow"


@app.get("/health")
def health():
    pg_ok = False
    try:
        with psycopg.connect(PG_DSN, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                pg_ok = True
    except Exception:
        pass
    return {
        "status": "ok" if pg_ok else "degraded",
        "postgres": pg_ok,
        "iris_configured": iris.configured,
        "allowed_tools": sorted(ALLOWED_TOOLS),
    }


@app.post("/tools/query_graylog")
def tool_query_graylog(req: GraylogQueryRequest):
    limit = max(1, min(100, req.limit))
    rng = max(30, min(86400, req.range_seconds))
    try:
        with httpx.Client(timeout=15) as client:
            r = client.get(
                f"{GRAYLOG_INTERNAL_URL}/api/search/universal/relative",
                params={"query": req.query, "range": rng, "limit": limit, "sort": "timestamp:desc"},
                auth=(GRAYLOG_USER, GRAYLOG_PASS),
                headers={"Accept": "application/json"},
            )
            r.raise_for_status()
            data = r.json()
    except Exception as e:
        audit(req.caller, "query_graylog", "allowed", "error", f"q={req.query}", str(e))
        raise HTTPException(status_code=502, detail=f"Graylog query failed: {e}")

    messages = []
    any_flagged = False
    for m in data.get("messages", []):
        msg = m.get("message", {})
        raw_text = str(msg.get("full_message") or msg.get("message") or "")
        clean_text, flag = sanitize_untrusted_text(raw_text)
        if flag:
            any_flagged = True
        messages.append(
            {
                "id": msg.get("_id", ""),
                "timestamp": msg.get("timestamp", ""),
                "source": msg.get("source", ""),
                "application_name": msg.get("application_name", ""),
                "message": clean_text,
                "guardrail_flag": flag,
            }
        )

    # Avoid flooding agent_audit_log with empty routine background triage polls
    if not (req.caller in {"cyberflight-triage", "secops-triage"} and len(messages) == 0 and not any_flagged):
        audit(
            req.caller,
            "query_graylog",
            "sanitized" if any_flagged else "allowed",
            "prompt_injection_suspected" if any_flagged else "",
            f"q={req.query} range={rng}s limit={limit}",
            f"returned {len(messages)} sanitized messages",
        )
    return {
        "total_results": data.get("total_results", len(messages)),
        "guardrail_sanitized": any_flagged,
        "messages": messages,
    }


@app.get("/tools/get_risk_register")
def tool_get_risk_register(caller: str = "secops-agent"):
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM v_risk_summary;")
            summary = cur.fetchone()
            cur.execute(
                "SELECT * FROM risks ORDER BY residual_score DESC, risk_id ASC;"
            )
            risks = cur.fetchall()
            cur.execute("SELECT * FROM v_expiring_acceptances;")
            expiring = cur.fetchall()
    audit(caller, "get_risk_register", "allowed", "", "read full register", f"{len(risks)} risks")
    return {"summary": summary, "risks": risks, "expiring_acceptances": expiring}


@app.post("/tools/upsert_risk")
def tool_upsert_risk(req: UpsertRiskRequest):
    status = validate_status(req.status)
    safe_iris_url = validate_safe_url(req.iris_case_url)
    il = clamp_score(req.inherent_likelihood)
    ii = clamp_score(req.inherent_impact)
    rl = clamp_score(req.residual_likelihood)
    ri = clamp_score(req.residual_impact)
    sev = severity_for_score(rl * ri)
    clean_ev, flag = sanitize_untrusted_text(req.evidence_summary, max_len=1000)
    gl_url = (
        f"{GRAYLOG_EXTERNAL_URI}/search?q={urllib.parse.quote(req.graylog_query)}"
        if req.graylog_query
        else f"{GRAYLOG_EXTERNAL_URI}/search?q=source:{urllib.parse.quote(req.asset_hostname)}"
    )

    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO risks (
                    risk_id, asset_hostname, title, category,
                    inherent_likelihood, inherent_impact,
                    residual_likelihood, residual_impact,
                    severity, status, policy_ref, compensating_controls,
                    acceptance_owner, acceptance_expiry,
                    graylog_query_url, iris_case_id, iris_case_url,
                    evidence_summary, updated_at
                )
                VALUES (
                    %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW()
                )
                ON CONFLICT (risk_id) DO UPDATE SET
                    title = EXCLUDED.title,
                    category = EXCLUDED.category,
                    inherent_likelihood = EXCLUDED.inherent_likelihood,
                    inherent_impact = EXCLUDED.inherent_impact,
                    residual_likelihood = EXCLUDED.residual_likelihood,
                    residual_impact = EXCLUDED.residual_impact,
                    severity = EXCLUDED.severity,
                    status = EXCLUDED.status,
                    policy_ref = CASE WHEN EXCLUDED.policy_ref <> '' THEN EXCLUDED.policy_ref ELSE risks.policy_ref END,
                    compensating_controls = CASE WHEN EXCLUDED.compensating_controls <> '' THEN EXCLUDED.compensating_controls ELSE risks.compensating_controls END,
                    graylog_query_url = EXCLUDED.graylog_query_url,
                    iris_case_id = CASE WHEN EXCLUDED.iris_case_id <> '' THEN EXCLUDED.iris_case_id ELSE risks.iris_case_id END,
                    iris_case_url = CASE WHEN EXCLUDED.iris_case_url <> '' THEN EXCLUDED.iris_case_url ELSE risks.iris_case_url END,
                    evidence_summary = EXCLUDED.evidence_summary,
                    updated_at = NOW()
                RETURNING *;
                """,
                (
                    req.risk_id, req.asset_hostname, req.title, req.category,
                    il, ii, rl, ri, sev, status, req.policy_ref, req.compensating_controls,
                    req.acceptance_owner, req.acceptance_expiry,
                    gl_url, req.iris_case_id, safe_iris_url, clean_ev,
                ),
            )
            row = cur.fetchone()
            cur.execute(
                """
                INSERT INTO risk_history (risk_id, inherent_score, residual_score, status, source)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (req.risk_id, il * ii, rl * ri, status, req.caller),
            )

    audit(
        req.caller,
        "upsert_risk",
        "sanitized" if flag else "allowed",
        flag,
        f"{req.risk_id} {req.asset_hostname} status={status} residual={rl*ri} ({sev})",
        f"upserted {req.risk_id}",
    )
    return {"status": "ok", "guardrail_flag": flag, "risk": row}


@app.post("/tools/create_iris_case")
def tool_create_iris_case(req: CreateCaseRequest):
    clean_desc, flag = sanitize_untrusted_text(req.description, max_len=14000 if req.raw_description else 2000)

    # Deduplicate in Postgres BEFORE calling IRIS so restarts/bucket rollovers cannot orphan duplicate cases
    try:
        with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
            with conn.cursor() as cur:
                if req.alert_key:
                    cur.execute("SELECT iris_case_id FROM alerts WHERE alert_key = %s LIMIT 1;", (req.alert_key,))
                    existing_alert = cur.fetchone()
                    if existing_alert and existing_alert.get("iris_case_id"):
                        cid = existing_alert["iris_case_id"]
                        curl = f"{iris.base_url}/case?cid={cid}" if iris.base_url else ""
                        audit(req.caller, "create_iris_case", "allowed", "deduplicated_alert", f"alert_key={req.alert_key}", f"reused case_id={cid}")
                        return {"status": "deduplicated", "case_id": cid, "case_url": curl, "guardrail_flag": flag}
                if req.risk_id:
                    cur.execute(
                        "SELECT iris_case_id, iris_case_url FROM risks WHERE risk_id = %s AND status = 'escalated' AND iris_case_id <> '' LIMIT 1;",
                        (req.risk_id,),
                    )
                    existing_risk = cur.fetchone()
                    if existing_risk:
                        cid = existing_risk["iris_case_id"]
                        curl = existing_risk.get("iris_case_url") or (f"{iris.base_url}/case?cid={cid}" if iris.base_url else "")
                        audit(req.caller, "create_iris_case", "allowed", "deduplicated_risk", f"risk_id={req.risk_id}", f"reused case_id={cid}")
                        return {"status": "deduplicated", "case_id": cid, "case_url": curl, "guardrail_flag": flag}
    except Exception as e:
        print(f"iris dedup check warning: {e}", flush=True)

    res = iris.create_case(
        title=req.title,
        description=clean_desc,
        soc_id=req.soc_id,
        severity=req.severity,
        asset_hostname=req.asset_hostname,
        policy_ref=req.policy_ref,
        classification_id=req.classification_id,
        case_tags=req.case_tags,
        state_id=req.state_id,
        raw_description=req.raw_description,
    )
    case_id = res.get("case_id", "")
    case_url = res.get("case_url", "")
    if req.alert_key:
        try:
            with psycopg.connect(PG_DSN, autocommit=True) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO alerts
                            (alert_key, asset_hostname, rule_id, severity, summary, sanitized_evidence,
                             graylog_message_id, iris_case_id, risk_id)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        ON CONFLICT (alert_key) DO NOTHING;
                        """,
                        (
                            req.alert_key, req.asset_hostname, req.rule_id or "manual",
                            req.severity, req.title[:240], clean_desc,
                            req.graylog_message_id, case_id, req.risk_id,
                        ),
                    )
        except Exception as e:
            print(f"alert insert warning: {e}", flush=True)

    audit(
        req.caller,
        "create_iris_case",
        "sanitized" if flag else "allowed",
        flag,
        f"{req.asset_hostname} {req.severity}: {req.title[:100]}",
        f"iris_status={res.get('status')} case_id={case_id}",
    )
    return {**res, "guardrail_flag": flag}


@app.post("/tools/search_policies")
def tool_search_policies(req: SearchPoliciesRequest):
    try:
        with httpx.Client(timeout=10) as client:
            r = client.post(
                f"{RAGD_URL}/search",
                json={"query": req.query, "top_k": max(1, min(10, req.top_k))},
            )
            r.raise_for_status()
            data = r.json()
    except Exception as e:
        audit(req.caller, "search_policies", "allowed", "error", req.query, str(e))
        raise HTTPException(status_code=502, detail=f"secops-ragd failed: {e}")

    audit(req.caller, "search_policies", "allowed", "", req.query[:120], f"{len(data.get('results', []))} hits")
    return data


@app.get("/tools/get_fleet_health")
def tool_get_fleet_health(caller: str = "secops-agent"):
    try:
        with httpx.Client(timeout=10) as client:
            r = client.get(f"{PROMETHEUS_URL}/api/v1/query", params={"query": "up"})
            r.raise_for_status()
            results = r.json().get("data", {}).get("result", [])
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Prometheus failed: {e}")
    hosts = [
        {
            "hostname": item.get("metric", {}).get("hostname", item.get("metric", {}).get("instance", "")),
            "job": item.get("metric", {}).get("job", ""),
            "status": "UP" if item.get("value", [0, "0"])[1] == "1" else "DOWN",
        }
        for item in results
    ]
    audit(caller, "get_fleet_health", "allowed", "", "prometheus up", f"{len(hosts)} targets")
    return {"targets": hosts}


@app.get("/tools/get_audit_log")
def tool_get_audit_log(limit: int = 25, caller: str = "secops-agent"):
    lim = max(1, min(100, limit))
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM agent_audit_log ORDER BY created_at DESC LIMIT %s;", (lim,))
            rows = cur.fetchall()
    return {"entries": rows}


@app.post("/tools/record_cve_finding")
def tool_record_cve_finding(req: RecordCveRequest):
    sev = req.severity if req.severity in {"Low", "Medium", "High", "Critical"} else "High"
    posture = req.risk_posture if req.risk_posture in {"unaccepted", "accepted_compensated", "escalated"} else "unaccepted"
    safe_advisory_url = validate_safe_url(req.advisory_url)
    clean_sum, flag = sanitize_untrusted_text(req.summary, max_len=900)
    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cve_findings (
                    cve_id, source_feed, asset_hostname, component, severity,
                    cvss_score, in_cisa_kev, policy_ref, risk_posture,
                    summary, advisory_url, updated_at
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW())
                ON CONFLICT (cve_id, asset_hostname) DO UPDATE SET
                    source_feed = EXCLUDED.source_feed,
                    component = EXCLUDED.component,
                    severity = EXCLUDED.severity,
                    cvss_score = COALESCE(EXCLUDED.cvss_score, cve_findings.cvss_score),
                    in_cisa_kev = EXCLUDED.in_cisa_kev OR cve_findings.in_cisa_kev,
                    policy_ref = EXCLUDED.policy_ref,
                    risk_posture = EXCLUDED.risk_posture,
                    summary = EXCLUDED.summary,
                    advisory_url = CASE WHEN EXCLUDED.advisory_url <> '' THEN EXCLUDED.advisory_url ELSE cve_findings.advisory_url END,
                    updated_at = NOW()
                RETURNING *;
                """,
                (
                    req.cve_id[:40], req.source_feed[:40], req.asset_hostname, req.component[:80],
                    sev, req.cvss_score, bool(req.in_cisa_kev), req.policy_ref[:40], posture,
                    clean_sum, safe_advisory_url[:300],
                ),
            )
            row = cur.fetchone()
    audit(
        req.caller,
        "record_cve_finding",
        "sanitized" if flag else "allowed",
        flag,
        f"{req.cve_id} {req.asset_hostname} ({req.source_feed}, KEV={req.in_cisa_kev}, posture={posture})",
        f"recorded {req.cve_id}",
    )
    return {"status": "ok", "guardrail_flag": flag, "finding": row}


@app.post("/tools/record_job_run")
def tool_record_job_run(req: RecordJobRequest):
    st = req.status if req.status in {"ok", "warning", "error"} else "ok"
    clean_sum, flag = sanitize_untrusted_text(req.summary, max_len=1000)
    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO scheduled_jobs (job_name, cadence, status, items_checked, findings_count, summary)
                VALUES (%s,%s,%s,%s,%s,%s)
                RETURNING *;
                """,
                (req.job_name[:64], req.cadence[:32], st, int(req.items_checked), int(req.findings_count), clean_sum),
            )
            row = cur.fetchone()
    audit(
        req.caller,
        "record_job_run",
        "sanitized" if flag else "allowed",
        flag,
        f"{req.job_name} ({req.cadence}) status={st} checked={req.items_checked} findings={req.findings_count}",
        clean_sum[:160],
    )
    return {"status": "ok", "job": row}


@app.get("/tools/list_iris_cases")
def tool_list_iris_cases(caller: str = "secops-agent"):
    res = iris.list_cases()
    raw_cases = res.get("data") if isinstance(res.get("data"), list) else (res.get("cases") if isinstance(res.get("cases"), list) else [])
    open_cases = 0
    closed_cases = 0
    cases: List[Dict[str, Any]] = []
    for c in raw_cases:
        if not isinstance(c, dict):
            continue
        state = str(c.get("state_name") or "").lower()
        close_date = c.get("case_close_date") or c.get("close_date")
        is_closed = bool(close_date) or "close" in state
        if is_closed:
            closed_cases += 1
        else:
            open_cases += 1
        clean_name, _ = sanitize_untrusted_text(str(c.get("case_name") or ""), max_len=160)
        cid = str(c.get("case_id") or "")
        cases.append(
            {
                "case_id": cid,
                "case_name": clean_name,
                "soc_id": str(c.get("case_soc_id") or "")[:64],
                "state": "closed" if is_closed else "open",
                "open_date": c.get("case_open_date") or "",
                "close_date": close_date or "",
                "case_url": f"{iris.base_url}/case?cid={cid}" if (iris.base_url and cid) else "",
            }
        )
    status = "ok" if res.get("status") not in {"error", "skipped"} else str(res.get("status"))
    audit(caller, "list_iris_cases", "allowed", "", "list IRIS cases", f"status={status} open={open_cases} closed={closed_cases}")
    return {
        "status": status,
        "total": len(cases),
        "open_cases": open_cases,
        "closed_cases": closed_cases,
        "cases": cases[:25],
    }


@app.post("/tools/record_vuln_finding")
def tool_record_vuln_finding(req: RecordVulnFindingRequest):
    sev = req.severity if req.severity in {"Info", "Low", "Medium", "High", "Critical"} else "Medium"
    posture = (
        req.risk_posture
        if req.risk_posture in {"unaccepted", "accepted_compensated", "escalated", "informational"}
        else "unaccepted"
    )
    clean_title, f1 = sanitize_untrusted_text(req.title, max_len=240)
    clean_ev, f2 = sanitize_untrusted_text(req.evidence, max_len=900)
    clean_rem, f3 = sanitize_untrusted_text(req.remediation, max_len=500)
    flag = f1 or f2 or f3
    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO vuln_scan_findings (
                    asset_hostname, scanner, template_id, target_endpoint,
                    severity, title, policy_ref, risk_posture,
                    evidence, remediation, updated_at
                )
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW())
                ON CONFLICT (asset_hostname, template_id, target_endpoint) DO UPDATE SET
                    scanner = EXCLUDED.scanner,
                    severity = EXCLUDED.severity,
                    title = EXCLUDED.title,
                    policy_ref = EXCLUDED.policy_ref,
                    risk_posture = EXCLUDED.risk_posture,
                    evidence = EXCLUDED.evidence,
                    remediation = EXCLUDED.remediation,
                    updated_at = NOW()
                RETURNING *;
                """,
                (
                    req.asset_hostname, req.scanner[:40], req.template_id[:80], req.target_endpoint[:160],
                    sev, clean_title, req.policy_ref[:40], posture, clean_ev, clean_rem,
                ),
            )
            row = cur.fetchone()
    audit(
        req.caller,
        "record_vuln_finding",
        "sanitized" if flag else "allowed",
        flag,
        f"{req.asset_hostname} {req.template_id} ({sev}, {posture})",
        f"endpoint={req.target_endpoint[:120]}",
    )
    return {"status": "ok", "guardrail_flag": flag, "finding": row}


@app.post("/tools/record_telemetry_health")
def tool_record_telemetry_health(req: RecordTelemetryHealthRequest):
    st = req.status if req.status in {"healthy", "silent_shipper", "host_down", "degraded"} else "degraded"
    clean_notes, flag = sanitize_untrusted_text(req.notes, max_len=500)
    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO telemetry_health (
                    asset_hostname, prometheus_status, graylog_msg_count_24h,
                    last_log_timestamp, status, notes, checked_at
                )
                VALUES (%s,%s,%s,%s,%s,%s,NOW())
                ON CONFLICT (asset_hostname) DO UPDATE SET
                    prometheus_status = EXCLUDED.prometheus_status,
                    graylog_msg_count_24h = EXCLUDED.graylog_msg_count_24h,
                    last_log_timestamp = EXCLUDED.last_log_timestamp,
                    status = EXCLUDED.status,
                    notes = EXCLUDED.notes,
                    checked_at = NOW()
                RETURNING *;
                """,
                (
                    req.asset_hostname, req.prometheus_status[:24], max(0, int(req.graylog_msg_count_24h)),
                    req.last_log_timestamp, st, clean_notes,
                ),
            )
            row = cur.fetchone()
    audit(
        req.caller,
        "record_telemetry_health",
        "sanitized" if flag else "allowed",
        flag,
        f"{req.asset_hostname} prom={req.prometheus_status} logs24h={req.graylog_msg_count_24h} status={st}",
        clean_notes[:160],
    )
    return {"status": "ok", "telemetry": row}


@app.post("/tools/record_digest_report")
def tool_record_digest_report(req: RecordDigestReportRequest):
    clean_exec, f1 = sanitize_untrusted_text(req.executive_summary, max_len=2000)
    clean_md, f2 = sanitize_untrusted_text(req.report_markdown, max_len=16000)
    flag = f1 or f2
    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO digest_reports (
                    period_label, generated_at, open_risks, open_critical, open_high,
                    accepted_risks, avg_inherent_score, avg_residual_score,
                    iris_open_cases, iris_closed_cases, total_cves, kev_matches,
                    vuln_findings_count, audit_total_calls, audit_sanitized_calls,
                    audit_blocked_calls, executive_summary, report_markdown
                )
                VALUES (%s,NOW(),%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (period_label) DO UPDATE SET
                    generated_at = NOW(),
                    open_risks = EXCLUDED.open_risks,
                    open_critical = EXCLUDED.open_critical,
                    open_high = EXCLUDED.open_high,
                    accepted_risks = EXCLUDED.accepted_risks,
                    avg_inherent_score = EXCLUDED.avg_inherent_score,
                    avg_residual_score = EXCLUDED.avg_residual_score,
                    iris_open_cases = EXCLUDED.iris_open_cases,
                    iris_closed_cases = EXCLUDED.iris_closed_cases,
                    total_cves = EXCLUDED.total_cves,
                    kev_matches = EXCLUDED.kev_matches,
                    vuln_findings_count = EXCLUDED.vuln_findings_count,
                    audit_total_calls = EXCLUDED.audit_total_calls,
                    audit_sanitized_calls = EXCLUDED.audit_sanitized_calls,
                    audit_blocked_calls = EXCLUDED.audit_blocked_calls,
                    executive_summary = EXCLUDED.executive_summary,
                    report_markdown = EXCLUDED.report_markdown
                RETURNING *;
                """,
                (
                    req.period_label[:32], int(req.open_risks), int(req.open_critical), int(req.open_high),
                    int(req.accepted_risks), req.avg_inherent_score, req.avg_residual_score,
                    int(req.iris_open_cases), int(req.iris_closed_cases), int(req.total_cves), int(req.kev_matches),
                    int(req.vuln_findings_count), int(req.audit_total_calls), int(req.audit_sanitized_calls),
                    int(req.audit_blocked_calls), clean_exec, clean_md,
                ),
            )
            row = cur.fetchone()
    audit(
        req.caller,
        "record_digest_report",
        "sanitized" if flag else "allowed",
        flag,
        f"period={req.period_label} risks={req.open_risks} cves={req.total_cves} vulns={req.vuln_findings_count}",
        f"stored digest {req.period_label}",
    )
    return {"status": "ok", "digest": row}


@app.get("/tools/get_digest_stats")
def tool_get_digest_stats(caller: str = "secops-agent"):
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_calls,
                    COUNT(*) FILTER (WHERE guardrail_decision = 'allowed') AS allowed_calls,
                    COUNT(*) FILTER (WHERE guardrail_decision = 'sanitized') AS sanitized_calls,
                    COUNT(*) FILTER (WHERE guardrail_decision = 'blocked') AS blocked_calls
                FROM agent_audit_log
                WHERE created_at >= NOW() - INTERVAL '30 days';
                """
            )
            audit_30d = cur.fetchone() or {}
            cur.execute(
                """
                SELECT
                    COUNT(*) AS snapshots,
                    MIN(residual_score) AS min_residual,
                    MAX(residual_score) AS max_residual,
                    ROUND(AVG(inherent_score), 1) AS avg_inherent,
                    ROUND(AVG(residual_score), 1) AS avg_residual
                FROM risk_history
                WHERE recorded_at >= NOW() - INTERVAL '30 days';
                """
            )
            risk_trend_30d = cur.fetchone() or {}
            cur.execute(
                """
                SELECT source_feed, COUNT(*) AS count,
                       COUNT(*) FILTER (WHERE in_cisa_kev) AS kev_count,
                       COUNT(*) FILTER (WHERE cvss_score IS NOT NULL) AS enriched_count
                FROM cve_findings
                GROUP BY source_feed
                ORDER BY count DESC;
                """
            )
            cve_by_feed = cur.fetchall()
            cur.execute(
                """
                SELECT severity, risk_posture, COUNT(*) AS count
                FROM vuln_scan_findings
                GROUP BY severity, risk_posture
                ORDER BY count DESC;
                """
            )
            vuln_breakdown = cur.fetchall()
            cur.execute("SELECT * FROM telemetry_health ORDER BY asset_hostname ASC;")
            telemetry = cur.fetchall()
            cur.execute(
                """
                SELECT job_name, status, COUNT(*) AS runs, MAX(finished_at) AS last_run
                FROM scheduled_jobs
                WHERE finished_at >= NOW() - INTERVAL '30 days'
                GROUP BY job_name, status
                ORDER BY job_name, status;
                """
            )
            jobs_30d = cur.fetchall()
    audit(caller, "get_digest_stats", "allowed", "", "30d digest aggregation", f"audit_calls={audit_30d.get('total_calls', 0)}")
    return {
        "audit_30d": audit_30d,
        "risk_trend_30d": risk_trend_30d,
        "cve_by_feed": cve_by_feed,
        "vuln_breakdown": vuln_breakdown,
        "telemetry": telemetry,
        "jobs_30d": jobs_30d,
    }


@app.get("/tools/get_digest_reports")
def tool_get_digest_reports(limit: int = 12, caller: str = "secops-agent"):
    lim = max(1, min(24, limit))
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM digest_reports ORDER BY generated_at DESC LIMIT %s;", (lim,))
            rows = cur.fetchall()
    return {"reports": rows}


@app.post("/tools/sync_host_inventory")
def tool_sync_host_inventory(req: SyncHostInventoryRequest):
    host = (req.asset_hostname or "").strip()
    if not host:
        raise HTTPException(status_code=400, detail="asset_hostname required")
    proc_rows = []
    any_flagged = False
    for p in req.processes[:500]:
        if not isinstance(p, dict):
            continue
        try:
            pid = int(p.get("pid", 0))
            ppid = int(p.get("ppid", 0))
            cpu_pct = max(0.0, min(1000.0, float(p.get("cpu_pct", 0.0))))
            mem_pct = max(0.0, min(100.0, float(p.get("mem_pct", 0.0))))
            rss_mb = max(0.0, float(p.get("rss_mb", 0.0)))
        except (ValueError, TypeError):
            continue
        if pid <= 0:
            continue
        cname, f1 = sanitize_untrusted_text(str(p.get("process_name") or ""), max_len=128)
        cmd, f2 = sanitize_untrusted_text(str(p.get("cmdline") or ""), max_len=300)
        uname, _ = sanitize_untrusted_text(str(p.get("username") or ""), max_len=64)
        lports, _ = sanitize_untrusted_text(str(p.get("listen_ports") or ""), max_len=160)
        pname, _ = sanitize_untrusted_text(str(p.get("package_name") or ""), max_len=128)
        pver, _ = sanitize_untrusted_text(str(p.get("package_version") or ""), max_len=128)
        if f1 or f2:
            any_flagged = True
        proc_rows.append((host, pid, ppid, uname, cname, cmd, cpu_pct, mem_pct, rss_mb, lports, pname, pver))

    pkg_rows = []
    seen_pkgs = set()
    for pk in req.packages[:2500]:
        if not isinstance(pk, dict):
            continue
        name, f1 = sanitize_untrusted_text(str(pk.get("package_name") or ""), max_len=128)
        ver, f2 = sanitize_untrusted_text(str(pk.get("version") or ""), max_len=128)
        arch, _ = sanitize_untrusted_text(str(pk.get("arch") or ""), max_len=32)
        eco, _ = sanitize_untrusted_text(str(pk.get("ecosystem") or ""), max_len=40)
        if not name or not ver:
            continue
        if f1 or f2:
            any_flagged = True
        key = (name, eco)
        if key in seen_pkgs:
            continue
        seen_pkgs.add(key)
        pkg_rows.append((host, name, ver, arch, eco, bool(pk.get("is_running", False))))

    with psycopg.connect(PG_DSN, autocommit=False) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM assets WHERE hostname = %s;", (host,))
            if cur.fetchone() is None:
                raise HTTPException(status_code=400, detail=f"Asset '{host}' not registered in assets table")
            if req.os_name:
                clean_os, _ = sanitize_untrusted_text(req.os_name, max_len=120)
                cur.execute(
                    "UPDATE assets SET os_name = %s, updated_at = NOW() WHERE hostname = %s;",
                    (clean_os, host),
                )
            # Atomic replace for processes on this host
            cur.execute("DELETE FROM host_processes WHERE asset_hostname = %s;", (host,))
            if proc_rows:
                cur.executemany(
                    """
                    INSERT INTO host_processes (
                        asset_hostname, pid, ppid, username, process_name, cmdline,
                        cpu_pct, mem_pct, rss_mb, listen_ports, package_name, package_version, collected_at
                    )
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW())
                    ON CONFLICT (asset_hostname, pid) DO UPDATE SET
                        ppid = EXCLUDED.ppid,
                        username = EXCLUDED.username,
                        process_name = EXCLUDED.process_name,
                        cmdline = EXCLUDED.cmdline,
                        cpu_pct = EXCLUDED.cpu_pct,
                        mem_pct = EXCLUDED.mem_pct,
                        rss_mb = EXCLUDED.rss_mb,
                        listen_ports = EXCLUDED.listen_ports,
                        package_name = EXCLUDED.package_name,
                        package_version = EXCLUDED.package_version,
                        collected_at = NOW();
                    """,
                    proc_rows,
                )
            # Upsert packages preserving matched_cves/highest_severity when version is unchanged; prune removed packages
            if pkg_rows:
                cur.executemany(
                    """
                    INSERT INTO host_packages (
                        asset_hostname, package_name, version, arch, ecosystem, is_running, collected_at
                    )
                    VALUES (%s,%s,%s,%s,%s,%s,NOW())
                    ON CONFLICT (asset_hostname, package_name, ecosystem) DO UPDATE SET
                        matched_cves = CASE WHEN host_packages.version = EXCLUDED.version THEN host_packages.matched_cves ELSE 0 END,
                        highest_severity = CASE WHEN host_packages.version = EXCLUDED.version THEN host_packages.highest_severity ELSE '' END,
                        version = EXCLUDED.version,
                        arch = EXCLUDED.arch,
                        is_running = EXCLUDED.is_running,
                        collected_at = NOW();
                    """,
                    pkg_rows,
                )
                keep_keys = [f"{r[1]}||{r[4]}" for r in pkg_rows]
                cur.execute(
                    "DELETE FROM host_packages WHERE asset_hostname = %s AND NOT ((package_name || '||' || ecosystem) = ANY(%s));",
                    (host, keep_keys),
                )
            else:
                cur.execute("DELETE FROM host_packages WHERE asset_hostname = %s;", (host,))
        conn.commit()

    audit(
        req.caller,
        "sync_host_inventory",
        "sanitized" if any_flagged else "allowed",
        "prompt_injection_suspected" if any_flagged else "",
        f"{host}: {len(proc_rows)} procs, {len(pkg_rows)} pkgs",
        "snapshot synced",
    )
    return {"status": "ok", "asset_hostname": host, "processes_synced": len(proc_rows), "packages_synced": len(pkg_rows)}


@app.get("/tools/get_host_inventory")
def tool_get_host_inventory(
    asset_hostname: str = "",
    listening_only: bool = False,
    running_packages_only: bool = False,
    vulnerable_only: bool = False,
    limit: int = 200,
    caller: str = "secops-agent",
):
    lim = max(1, min(2000, int(limit)))
    proc_where = []
    proc_params: List[Any] = []
    pkg_where = []
    pkg_params: List[Any] = []

    if asset_hostname:
        proc_where.append("asset_hostname = %s")
        proc_params.append(asset_hostname)
        pkg_where.append("asset_hostname = %s")
        pkg_params.append(asset_hostname)
    if listening_only:
        proc_where.append("listen_ports <> ''")
    if running_packages_only:
        pkg_where.append("is_running = TRUE")
    if vulnerable_only:
        pkg_where.append("matched_cves > 0")

    proc_sql = (
        "SELECT asset_hostname, pid, ppid, username, process_name, cmdline, cpu_pct, mem_pct, rss_mb, "
        "listen_ports, package_name, package_version, collected_at FROM host_processes "
        + ("WHERE " + " AND ".join(proc_where) + " " if proc_where else "")
        + "ORDER BY (listen_ports <> '') DESC, rss_mb DESC LIMIT %s;"
    )
    proc_params.append(lim)

    pkg_sql = (
        "SELECT asset_hostname, package_name, version, arch, ecosystem, is_running, matched_cves, highest_severity, collected_at "
        "FROM host_packages "
        + ("WHERE " + " AND ".join(pkg_where) + " " if pkg_where else "")
        + "ORDER BY matched_cves DESC, is_running DESC, package_name ASC LIMIT %s;"
    )
    pkg_params.append(lim)

    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(proc_sql, proc_params)
            processes = cur.fetchall()
            cur.execute(pkg_sql, pkg_params)
            packages = cur.fetchall()
            cur.execute(
                """
                SELECT a.hostname,
                       (SELECT COUNT(*) FROM host_processes hp WHERE hp.asset_hostname = a.hostname) AS processes,
                       (SELECT COUNT(*) FROM host_processes hp WHERE hp.asset_hostname = a.hostname AND hp.listen_ports <> '') AS listening,
                       (SELECT COUNT(*) FROM host_packages pk WHERE pk.asset_hostname = a.hostname) AS packages,
                       (SELECT COUNT(*) FROM host_packages pk WHERE pk.asset_hostname = a.hostname AND pk.matched_cves > 0) AS vulnerable_packages
                FROM assets a
                ORDER BY a.hostname ASC;
                """
            )
            counts = cur.fetchall()
    return {"counts": counts, "processes": processes, "packages": packages}


@app.post("/tools/update_package_cve_counts")
def tool_update_package_cve_counts(req: UpdatePackageCveCountsRequest):
    updated = 0
    allowed_sev = {"", "Info", "Low", "Medium", "High", "Critical"}
    with psycopg.connect(PG_DSN, autocommit=True) as conn:
        with conn.cursor() as cur:
            for item in req.items[:1000]:
                sev = item.highest_severity if item.highest_severity in allowed_sev else ""
                cur.execute(
                    """
                    UPDATE host_packages
                    SET matched_cves = %s, highest_severity = %s
                    WHERE asset_hostname = %s AND package_name = %s AND ecosystem = %s;
                    """,
                    (max(0, int(item.matched_cves)), sev, item.asset_hostname, item.package_name, item.ecosystem),
                )
                updated += cur.rowcount
    audit(req.caller, "update_package_cve_counts", "allowed", "", f"{len(req.items)} updates", f"updated={updated}")
    return {"status": "ok", "updated": updated}


@app.get("/tools/get_all_cve_findings")
def tool_get_all_cve_findings(caller: str = "secops-agent"):
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT cf.cve_id, cf.source_feed, cf.asset_hostname, cf.component, cf.severity,
                       cf.cvss_score, cf.in_cisa_kev, cf.policy_ref, cf.risk_posture,
                       cf.summary, cf.advisory_url, cf.detected_at, cf.updated_at,
                       a.environment, a.criticality, a.role, a.owner, a.os_name
                FROM cve_findings cf
                JOIN assets a ON a.hostname = cf.asset_hostname
                ORDER BY cf.in_cisa_kev DESC, cf.cvss_score DESC NULLS LAST, cf.cve_id ASC;
                """
            )
            rows = cur.fetchall()
    return {"findings": rows, "count": len(rows)}


@app.post("/tools/upsert_cve_ticket")
def tool_upsert_cve_ticket(req: UpsertCveTicketRequest):
    allowed_sev = {"Low", "Medium", "High", "Critical"}
    allowed_sla = {"on_track", "at_risk", "triage_breached", "remediate_breached", "closed"}
    raw_sev = req.raw_severity if req.raw_severity in allowed_sev else "High"
    eff_sev = req.effective_severity if req.effective_severity in allowed_sev else raw_sev
    sla_st = req.sla_status if req.sla_status in allowed_sla else "on_track"
    safe_url = validate_safe_url(req.iris_case_url)
    clean_sum, f1 = sanitize_untrusted_text(req.evaluation_summary, max_len=1500)
    clean_md, f2 = sanitize_untrusted_text(req.ticket_markdown, max_len=16000)
    flag = f1 or f2

    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cve_tickets (
                    cve_id, iris_case_id, iris_case_url, soc_id,
                    raw_severity, effective_severity, cvss_score, cvss_vector, cwe,
                    epss_score, epss_percentile, in_cisa_kev,
                    impacted_hosts, impacted_host_count, running_exposure, listening_exposure,
                    policy_refs, sla_triage_hours, sla_remediate_hours,
                    opened_at, triage_due_at, remediate_due_at,
                    sla_status, iris_state, evaluation_summary, ticket_markdown,
                    last_notified_at, updated_at
                )
                VALUES (
                    %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,
                    COALESCE(%s, NOW()),
                    COALESCE(%s, NOW() + make_interval(hours => %s)),
                    COALESCE(%s, NOW() + make_interval(hours => %s)),
                    %s,%s,%s,%s,%s,NOW()
                )
                ON CONFLICT (cve_id) DO UPDATE SET
                    iris_case_id = CASE WHEN EXCLUDED.iris_case_id <> '' THEN EXCLUDED.iris_case_id ELSE cve_tickets.iris_case_id END,
                    iris_case_url = CASE WHEN EXCLUDED.iris_case_url <> '' THEN EXCLUDED.iris_case_url ELSE cve_tickets.iris_case_url END,
                    soc_id = CASE WHEN EXCLUDED.soc_id <> '' THEN EXCLUDED.soc_id ELSE cve_tickets.soc_id END,
                    raw_severity = EXCLUDED.raw_severity,
                    effective_severity = EXCLUDED.effective_severity,
                    cvss_score = COALESCE(EXCLUDED.cvss_score, cve_tickets.cvss_score),
                    cvss_vector = CASE WHEN EXCLUDED.cvss_vector <> '' THEN EXCLUDED.cvss_vector ELSE cve_tickets.cvss_vector END,
                    cwe = CASE WHEN EXCLUDED.cwe <> '' THEN EXCLUDED.cwe ELSE cve_tickets.cwe END,
                    epss_score = COALESCE(EXCLUDED.epss_score, cve_tickets.epss_score),
                    epss_percentile = COALESCE(EXCLUDED.epss_percentile, cve_tickets.epss_percentile),
                    in_cisa_kev = EXCLUDED.in_cisa_kev OR cve_tickets.in_cisa_kev,
                    impacted_hosts = EXCLUDED.impacted_hosts,
                    impacted_host_count = EXCLUDED.impacted_host_count,
                    running_exposure = EXCLUDED.running_exposure,
                    listening_exposure = EXCLUDED.listening_exposure,
                    policy_refs = EXCLUDED.policy_refs,
                    sla_triage_hours = EXCLUDED.sla_triage_hours,
                    sla_remediate_hours = EXCLUDED.sla_remediate_hours,
                    triage_due_at = COALESCE(%s, cve_tickets.triage_due_at),
                    remediate_due_at = COALESCE(%s, cve_tickets.remediate_due_at),
                    sla_status = EXCLUDED.sla_status,
                    iris_state = EXCLUDED.iris_state,
                    evaluation_summary = EXCLUDED.evaluation_summary,
                    ticket_markdown = CASE WHEN EXCLUDED.ticket_markdown <> '' THEN EXCLUDED.ticket_markdown ELSE cve_tickets.ticket_markdown END,
                    last_notified_at = COALESCE(EXCLUDED.last_notified_at, cve_tickets.last_notified_at),
                    updated_at = NOW()
                RETURNING *;
                """,
                (
                    req.cve_id[:48], req.iris_case_id[:32], safe_url[:300], req.soc_id[:64],
                    raw_sev, eff_sev, req.cvss_score, req.cvss_vector[:100], req.cwe[:80],
                    req.epss_score, req.epss_percentile, bool(req.in_cisa_kev),
                    req.impacted_hosts[:500], int(req.impacted_host_count), bool(req.running_exposure), bool(req.listening_exposure),
                    req.policy_refs[:160], int(req.sla_triage_hours), int(req.sla_remediate_hours),
                    req.opened_at,
                    req.triage_due_at, int(req.sla_triage_hours),
                    req.remediate_due_at, int(req.sla_remediate_hours),
                    sla_st, req.iris_state[:40], clean_sum, clean_md,
                    req.last_notified_at,
                    req.triage_due_at, req.remediate_due_at,
                ),
            )
            row = cur.fetchone()
    audit(
        req.caller,
        "upsert_cve_ticket",
        "sanitized" if flag else "allowed",
        flag,
        f"{req.cve_id} eff={eff_sev} sla={sla_st} iris={req.iris_case_id}",
        f"hosts={req.impacted_host_count}",
    )
    return {"status": "ok", "ticket": row}


@app.get("/tools/get_cve_tickets")
def tool_get_cve_tickets(limit: int = 200, caller: str = "secops-agent"):
    lim = max(1, min(500, int(limit)))
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT cve_id, iris_case_id, iris_case_url, soc_id, raw_severity, effective_severity,
                       cvss_score, cvss_vector, cwe, epss_score, epss_percentile, in_cisa_kev,
                       impacted_hosts, impacted_host_count, running_exposure, listening_exposure,
                       policy_refs, sla_triage_hours, sla_remediate_hours, opened_at,
                       triage_due_at, remediate_due_at, sla_status, iris_state,
                       evaluation_summary, last_notified_at, updated_at
                FROM cve_tickets
                ORDER BY
                    CASE effective_severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
                    in_cisa_kev DESC,
                    cvss_score DESC NULLS LAST,
                    cve_id ASC
                LIMIT %s;
                """,
                (lim,),
            )
            rows = cur.fetchall()
    return {"tickets": rows, "count": len(rows)}


@app.post("/tools/add_iris_task")
def tool_add_iris_task(req: AddIrisTaskRequest):
    clean_title, f1 = sanitize_untrusted_text(req.title, max_len=180)
    clean_desc, f2 = sanitize_untrusted_text(req.description, max_len=2000)
    flag = f1 or f2
    res = iris.add_case_task(
        case_id=req.case_id,
        title=clean_title,
        description=clean_desc,
        tags=req.tags,
        status_id=req.status_id,
    )
    audit(
        req.caller,
        "add_iris_task",
        "sanitized" if flag else "allowed",
        flag,
        f"case={req.case_id} title={clean_title[:80]}",
        f"status={res.get('status')}",
    )
    return res


@app.post("/tools/record_alert_notification")
def tool_record_alert_notification(req: RecordAlertNotificationRequest):
    allowed_st = {"sent", "queued_no_smtp_creds", "failed", "skipped"}
    st = req.status if req.status in allowed_st else "failed"
    clean_subj, _ = sanitize_untrusted_text(req.subject, max_len=240)
    clean_detail, _ = sanitize_untrusted_text(req.detail, max_len=500)
    with psycopg.connect(PG_DSN, autocommit=True, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO alert_notifications
                    (channel, recipient, severity, category, subject, status, related_cve_id, iris_case_id, detail)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                RETURNING *;
                """,
                (
                    req.channel[:24], req.recipient[:160], req.severity[:24], req.category[:40],
                    clean_subj, st, req.related_cve_id[:48], req.iris_case_id[:32], clean_detail,
                ),
            )
            row = cur.fetchone()
    return {"status": "ok", "notification": row}


@app.get("/tools/get_alert_notifications")
def tool_get_alert_notifications(limit: int = 50, caller: str = "secops-agent"):
    lim = max(1, min(100, int(limit)))
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM alert_notifications ORDER BY created_at DESC LIMIT %s;", (lim,))
            rows = cur.fetchall()
    return {"notifications": rows, "count": len(rows)}


@app.get("/tools/get_workflow_summary")
def tool_get_workflow_summary(caller: str = "secops-agent"):
    with psycopg.connect(PG_DSN, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM v_workflow_summary;")
            summary = cur.fetchone()
            cur.execute(
                """
                SELECT cve_id, source_feed, asset_hostname, component, severity, cvss_score,
                       in_cisa_kev, policy_ref, risk_posture, summary, advisory_url, updated_at
                FROM cve_findings
                ORDER BY in_cisa_kev DESC, cvss_score DESC NULLS LAST, updated_at DESC
                LIMIT 35;
                """
            )
            cves = cur.fetchall()
            cur.execute(
                """
                SELECT job_name, cadence, status, items_checked, findings_count, summary, finished_at
                FROM scheduled_jobs
                ORDER BY finished_at DESC
                LIMIT 20;
                """
            )
            jobs = cur.fetchall()
            cur.execute("SELECT * FROM telemetry_health ORDER BY asset_hostname ASC;")
            telemetry = cur.fetchall()
            cur.execute(
                """
                SELECT asset_hostname, scanner, template_id, target_endpoint, severity,
                       title, policy_ref, risk_posture, evidence, remediation, updated_at
                FROM vuln_scan_findings
                ORDER BY
                    CASE severity
                        WHEN 'Critical' THEN 1
                        WHEN 'High' THEN 2
                        WHEN 'Medium' THEN 3
                        WHEN 'Low' THEN 4
                        ELSE 5
                    END,
                    updated_at DESC
                LIMIT 25;
                """
            )
            vuln_findings = cur.fetchall()
            cur.execute(
                """
                SELECT period_label, generated_at, open_risks, open_critical, open_high,
                       accepted_risks, avg_inherent_score, avg_residual_score,
                       iris_open_cases, iris_closed_cases, total_cves, kev_matches,
                       vuln_findings_count, audit_total_calls, audit_sanitized_calls,
                       audit_blocked_calls, executive_summary
                FROM digest_reports
                ORDER BY generated_at DESC
                LIMIT 1;
                """
            )
            latest_digest = cur.fetchone()
    return {
        "summary": summary,
        "cves": cves,
        "jobs": jobs,
        "telemetry": telemetry,
        "vuln_findings": vuln_findings,
        "latest_digest": latest_digest,
    }


@app.post("/mcp/call")
def mcp_call(req: McpCallRequest):
    if req.name not in ALLOWED_TOOLS:
        audit(req.caller, req.name, "blocked", "tool_not_allowlisted", str(req.arguments)[:200], "BLOCKED")
        raise HTTPException(status_code=403, detail=f"Tool '{req.name}' is not allowlisted")
    args = dict(req.arguments)
    args["caller"] = req.caller
    if req.name == "query_graylog":
        return tool_query_graylog(GraylogQueryRequest(**args))
    if req.name == "get_risk_register":
        return tool_get_risk_register(caller=req.caller)
    if req.name == "upsert_risk":
        return tool_upsert_risk(UpsertRiskRequest(**args))
    if req.name == "create_iris_case":
        return tool_create_iris_case(CreateCaseRequest(**args))
    if req.name == "list_iris_cases":
        return tool_list_iris_cases(caller=req.caller)
    if req.name == "search_policies":
        return tool_search_policies(SearchPoliciesRequest(**args))
    if req.name == "get_fleet_health":
        return tool_get_fleet_health(caller=req.caller)
    if req.name == "get_audit_log":
        return tool_get_audit_log(limit=int(args.get("limit", 25)), caller=req.caller)
    if req.name == "record_cve_finding":
        return tool_record_cve_finding(RecordCveRequest(**args))
    if req.name == "record_job_run":
        return tool_record_job_run(RecordJobRequest(**args))
    if req.name == "record_vuln_finding":
        return tool_record_vuln_finding(RecordVulnFindingRequest(**args))
    if req.name == "record_telemetry_health":
        return tool_record_telemetry_health(RecordTelemetryHealthRequest(**args))
    if req.name == "record_digest_report":
        return tool_record_digest_report(RecordDigestReportRequest(**args))
    if req.name == "get_digest_stats":
        return tool_get_digest_stats(caller=req.caller)
    if req.name == "get_digest_reports":
        return tool_get_digest_reports(limit=int(args.get("limit", 12)), caller=req.caller)
    if req.name == "get_workflow_summary":
        return tool_get_workflow_summary(caller=req.caller)
    if req.name == "sync_host_inventory":
        return tool_sync_host_inventory(SyncHostInventoryRequest(**args))
    if req.name == "get_host_inventory":
        return tool_get_host_inventory(
            asset_hostname=str(args.get("asset_hostname", "")),
            listening_only=bool(args.get("listening_only", False)),
            running_packages_only=bool(args.get("running_packages_only", False)),
            vulnerable_only=bool(args.get("vulnerable_only", False)),
            limit=int(args.get("limit", 200)),
            caller=req.caller,
        )
    if req.name == "update_package_cve_counts":
        return tool_update_package_cve_counts(UpdatePackageCveCountsRequest(**args))
    if req.name == "get_all_cve_findings":
        return tool_get_all_cve_findings(caller=req.caller)
    if req.name == "upsert_cve_ticket":
        return tool_upsert_cve_ticket(UpsertCveTicketRequest(**args))
    if req.name == "get_cve_tickets":
        return tool_get_cve_tickets(limit=int(args.get("limit", 200)), caller=req.caller)
    if req.name == "add_iris_task":
        return tool_add_iris_task(AddIrisTaskRequest(**args))
    if req.name == "record_alert_notification":
        return tool_record_alert_notification(RecordAlertNotificationRequest(**args))
    if req.name == "get_alert_notifications":
        return tool_get_alert_notifications(limit=int(args.get("limit", 50)), caller=req.caller)
    raise HTTPException(status_code=400, detail="Unhandled tool")


@app.get("/mcp/tools")
def mcp_list_tools():
    return {
        "tools": [
            {"name": "query_graylog", "description": "Read-only sanitized log search in Graylog"},
            {"name": "get_risk_register", "description": "Read Living Risk Register summary, risks, and expiring acceptances"},
            {"name": "upsert_risk", "description": "Policy-checked create/update of a risk record (with history snapshot)"},
            {"name": "create_iris_case", "description": "Open a DFIR-IRIS incident case with sanitized evidence"},
            {"name": "list_iris_cases", "description": "Read sanitized DFIR-IRIS case list with open/closed counts"},
            {"name": "search_policies", "description": "Search as-built docs, risk acceptances, and runbooks in CyberFlight RAGD"},
            {"name": "get_fleet_health", "description": "Read Prometheus up/down target health"},
            {"name": "get_audit_log", "description": "Read recent agent guardrail audit entries"},
            {"name": "record_cve_finding", "description": "Store sanitized CVE/KEV finding correlated against asset & policy posture"},
            {"name": "record_job_run", "description": "Record a scheduled SecOps workflow execution result"},
            {"name": "record_vuln_finding", "description": "Store non-destructive vulnerability scan finding correlated with policy posture"},
            {"name": "record_telemetry_health", "description": "Store daily Graylog + Prometheus telemetry freshness status per host"},
            {"name": "record_digest_report", "description": "Store monthly risk posture and guardrail audit digest report"},
            {"name": "get_digest_stats", "description": "Read 30-day aggregated audit, risk trend, CVE, scan, and telemetry metrics"},
            {"name": "get_digest_reports", "description": "Read stored monthly risk posture digest reports"},
            {"name": "get_workflow_summary", "description": "Read CVE/KEV findings, telemetry health, scan findings, latest digest, and job runs"},
            {"name": "sync_host_inventory", "description": "Replace a target host's sanitized running-process & installed-package snapshot"},
            {"name": "get_host_inventory", "description": "Query running processes, listening ports, and exact software/package versions"},
            {"name": "update_package_cve_counts", "description": "Update matched CVE counts and highest severity on host_packages rows"},
            {"name": "get_all_cve_findings", "description": "Read all CVE findings joined with asset environment, role, and criticality"},
            {"name": "upsert_cve_ticket", "description": "Create or update a contextual CVE evaluation ticket and SLA tracker"},
            {"name": "get_cve_tickets", "description": "Read tracked CVE remediation tickets and SLA statuses"},
            {"name": "add_iris_task", "description": "Add a structured remediation or SLA task to a DFIR-IRIS case"},
            {"name": "record_alert_notification", "description": "Append an email alert delivery record to alert_notifications"},
            {"name": "get_alert_notifications", "description": "Read recent email alert notification delivery records"},
        ]
    }
