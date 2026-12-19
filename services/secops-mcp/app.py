"""Guardrailed MCP & REST tool gateway for the autonomous SecOps agent."""
import hmac
import os
import urllib.parse
from datetime import date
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
    clean_desc, flag = sanitize_untrusted_text(req.description, max_len=2000)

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
                ORDER BY in_cisa_kev DESC, updated_at DESC
                LIMIT 25;
                """
            )
            cves = cur.fetchall()
            cur.execute(
                """
                SELECT job_name, cadence, status, items_checked, findings_count, summary, finished_at
                FROM scheduled_jobs
                ORDER BY finished_at DESC
                LIMIT 15;
                """
            )
            jobs = cur.fetchall()
    return {"summary": summary, "cves": cves, "jobs": jobs}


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
    if req.name == "get_workflow_summary":
        return tool_get_workflow_summary(caller=req.caller)
    raise HTTPException(status_code=400, detail="Unhandled tool")


@app.get("/mcp/tools")
def mcp_list_tools():
    return {
        "tools": [
            {"name": "query_graylog", "description": "Read-only sanitized log search in Graylog"},
            {"name": "get_risk_register", "description": "Read Living Risk Register summary, risks, and expiring acceptances"},
            {"name": "upsert_risk", "description": "Policy-checked create/update of a risk record (with history snapshot)"},
            {"name": "create_iris_case", "description": "Open a DFIR-IRIS incident case with sanitized evidence"},
            {"name": "search_policies", "description": "Search as-built docs, risk acceptances, and runbooks in CyberFlight RAGD"},
            {"name": "get_fleet_health", "description": "Read Prometheus up/down target health"},
            {"name": "get_audit_log", "description": "Read recent agent guardrail audit entries"},
            {"name": "record_cve_finding", "description": "Store sanitized CVE/KEV finding correlated against asset & policy posture"},
            {"name": "record_job_run", "description": "Record a scheduled SecOps workflow execution result"},
            {"name": "get_workflow_summary", "description": "Read CVE/KEV findings, workflow stats, and recent scheduled job runs"},
        ]
    }
