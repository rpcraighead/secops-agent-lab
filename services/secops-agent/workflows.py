"""Scheduled CyberFlight SecOps Workflows:
1. Authoritative CVE & CISA KEV sweep (+ OSV.dev) correlated against CyberFlight RAGD
2. Non-destructive scoped infrastructure & banner posture review (lab targets only)
3. Daily risk-acceptance expiry governance check
"""
import asyncio
import os
import socket
import time
from typing import Any, Dict, List

import httpx

MCP_URL = os.environ.get("MCP_URL", "http://cyberflight-mcp:8100").rstrip("/")
MCP_API_TOKEN = os.environ.get("MCP_API_TOKEN", "").strip()
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"

ASSET_PROFILES = [
    {
        "hostname": "lab-legacy-centos7",
        "ip_env": "TARGET_CENTOS7_IP",
        "products": [("linux", "kernel"), ("openbsd", "openssh"), ("openssl", "openssl"), ("sudo", "sudo"), ("centos", "centos")],
        "policy_ref": "",
        "default_posture": "unaccepted",
        "ports": [(22, "ssh"), (9100, "http")],
    },
    {
        "hostname": "lab-app-rocky9",
        "ip_env": "TARGET_ROCKY9_IP",
        "products": [("apache", "tomcat"), ("apache", "log4j")],
        "policy_ref": "RA-2026-001",
        "default_posture": "accepted_compensated",
        "ports": [(22, "ssh"), (8088, "http"), (9100, "http")],
    },
    {
        "hostname": "lab-db-ubuntu22",
        "ip_env": "TARGET_UBUNTU22_IP",
        "products": [("php", "php"), ("postgresql", "postgresql")],
        "policy_ref": "RA-2026-002",
        "default_posture": "accepted_compensated",
        "ports": [(22, "ssh"), (8089, "http"), (9100, "http")],
    },
    {
        "hostname": "lab-legacy-win10",
        "ip_env": "TARGET_WIN10_IP",
        "products": [("microsoft", "windows")],
        "policy_ref": "",
        "default_posture": "unaccepted",
        "ports": [(22, "ssh"), (3389, "tcp"), (9182, "http")],
    },
]

_workflow_state: Dict[str, Any] = {
    "last_cve_sweep": None,
    "last_infra_review": None,
    "last_expiry_check": None,
}


def _mcp_headers() -> Dict[str, str]:
    return {"Authorization": f"Bearer {MCP_API_TOKEN}"} if MCP_API_TOKEN else {}


async def _mcp_get(path: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.get(f"{MCP_URL}{path}", params=params or {"caller": "cyberflight-workflow"}, headers=_mcp_headers())
        r.raise_for_status()
        return r.json()


async def _mcp_post(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=20) as client:
        r = await client.post(f"{MCP_URL}{path}", json=payload, headers=_mcp_headers())
        r.raise_for_status()
        return r.json()


async def run_cve_kev_sweep() -> Dict[str, Any]:
    """Pull live CISA KEV + OSV.dev advisories, correlate against RAGD policies, store top hits."""
    checked = 0
    recorded = 0
    errors: List[str] = []
    kev_vulns: List[Dict[str, Any]] = []

    try:
        async with httpx.AsyncClient(timeout=25) as client:
            r = await client.get(CISA_KEV_URL)
            r.raise_for_status()
            kev_vulns = r.json().get("vulnerabilities", [])
            checked += len(kev_vulns)
    except Exception as e:
        errors.append(f"CISA KEV fetch failed: {type(e).__name__}")

    # Sort newest KEV additions first so matches highlight current threats
    kev_vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)

    for asset in ASSET_PROFILES:
        host = asset["hostname"]
        # Confirm active risk acceptance in CyberFlight RAGD if policy_ref is set
        posture = asset["default_posture"]
        policy_ref = asset["policy_ref"]
        if policy_ref:
            try:
                rag = await _mcp_post(
                    "/tools/search_policies",
                    {"query": f"{host} {policy_ref} compensating controls", "top_k": 1, "caller": "cyberflight-workflow"},
                )
                if rag.get("results") and policy_ref.lower() in rag["results"][0].get("doc_path", "").lower():
                    posture = "accepted_compensated"
            except Exception:
                pass

        hits_for_host = 0
        for v in kev_vulns:
            vendor = str(v.get("vendorProject", "")).strip().lower()
            product = str(v.get("product", "")).strip().lower()
            if not any(vp in vendor and pp in product for vp, pp in asset["products"]):
                continue
            cve_id = v.get("cveID", "")
            if not cve_id:
                continue
            comp = f"{v.get('vendorProject', '')} {v.get('product', '')}".strip() or "matched-component"
            summary = f"{v.get('vulnerabilityName', '')} — {v.get('shortDescription', '')} (KEV added {v.get('dateAdded', '')})"
            await _mcp_post(
                "/tools/record_cve_finding",
                {
                    "cve_id": cve_id,
                    "source_feed": "CISA-KEV",
                    "asset_hostname": host,
                    "component": comp[:80],
                    "severity": "Critical" if posture == "unaccepted" else "High",
                    "cvss_score": None,
                    "in_cisa_kev": True,
                    "policy_ref": policy_ref,
                    "risk_posture": posture,
                    "summary": summary[:850],
                    "advisory_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    "caller": "cyberflight-workflow",
                },
            )
            recorded += 1
            hits_for_host += 1
            if hits_for_host >= 3:
                break

    # Supplement with OSV.dev check for intentionally retained legacy Tomcat 8.5 on lab-app-rocky9
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.post(
                OSV_QUERY_URL,
                json={"package": {"name": "org.apache.tomcat:tomcat-catalina", "ecosystem": "Maven"}, "version": "8.5.75"},
            )
            r.raise_for_status()
            osv_vulns = r.json().get("vulns", [])
            checked += len(osv_vulns)
            for ov in osv_vulns[:2]:
                aliases = ov.get("aliases") or []
                cve = next((a for a in aliases if a.startswith("CVE-")), ov.get("id", ""))
                if not cve:
                    continue
                await _mcp_post(
                    "/tools/record_cve_finding",
                    {
                        "cve_id": cve,
                        "source_feed": "OSV.dev",
                        "asset_hostname": "lab-app-rocky9",
                        "component": "org.apache.tomcat:tomcat-catalina 8.5.75",
                        "severity": "High",
                        "cvss_score": None,
                        "in_cisa_kev": False,
                        "policy_ref": "RA-2026-001",
                        "risk_posture": "accepted_compensated",
                        "summary": ov.get("summary") or ov.get("details", "")[:600],
                        "advisory_url": f"https://osv.dev/vulnerability/{ov.get('id', cve)}",
                        "caller": "cyberflight-workflow",
                    },
                )
                recorded += 1
    except Exception as e:
        errors.append(f"OSV.dev fetch warning: {type(e).__name__}")

    status = "error" if (recorded == 0 and errors) else ("warning" if errors else "ok")
    summary_text = (
        f"Checked {checked} authoritative advisory entries; recorded {recorded} top correlated CVE/KEV findings."
        + (f" Notes: {'; '.join(errors)}" if errors else "")
    )
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "cve_kev_sweep",
            "cadence": "every 6h",
            "status": status,
            "items_checked": checked,
            "findings_count": recorded,
            "summary": summary_text,
            "caller": "cyberflight-workflow",
        },
    )
    _workflow_state["last_cve_sweep"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {"job": "cve_kev_sweep", "status": status, "checked": checked, "recorded": recorded, "summary": summary_text}


def _grab_banner(ip: str, port: int, kind: str) -> str:
    try:
        with socket.create_connection((ip, port), timeout=2.0) as s:
            s.settimeout(2.0)
            if kind == "ssh":
                data = s.recv(128).decode("utf-8", errors="replace").strip()
                return data[:80] if data else "open (no banner)"
            if kind == "http":
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: lab\r\n\r\n")
                resp = s.recv(512).decode("utf-8", errors="replace")
                headers = []
                for line in resp.splitlines():
                    low = line.lower()
                    if low.startswith("server:") or low.startswith("x-powered-by:"):
                        headers.append(line.strip())
                return " | ".join(headers) if headers else "http-open"
            return "open"
    except Exception:
        return "closed/unreachable"


async def run_infra_posture_review() -> Dict[str, Any]:
    """Safe, non-destructive TCP/banner review strictly scoped to configured lab targets."""
    fleet = await _mcp_get("/tools/get_fleet_health", {"caller": "cyberflight-workflow"})
    prom_map = {t["hostname"]: t["status"] for t in fleet.get("targets", [])}

    findings = 0
    checked = 0
    report: List[Dict[str, Any]] = []
    notes: List[str] = []

    loop = asyncio.get_running_loop()
    for asset in ASSET_PROFILES:
        host = asset["hostname"]
        ip = os.environ.get(asset["ip_env"], "").strip()
        if not ip:
            notes.append(f"{host}: {asset['ip_env']} unset")
            continue
        prom_status = prom_map.get(host, "UNKNOWN")
        port_results = {}
        for port, kind in asset["ports"]:
            checked += 1
            banner = await loop.run_in_executor(None, _grab_banner, ip, port, kind)
            port_results[str(port)] = banner
            if "unreachable" in banner or "closed" in banner:
                findings += 1
                notes.append(f"{host}:{port} unreachable")
            elif "apache-coyote" in banner.lower() or "php/7.4" in banner.lower() or "openssh_7." in banner.lower():
                findings += 1
                notes.append(f"{host}:{port} legacy banner ({banner})")
        if prom_status != "UP":
            findings += 1
            notes.append(f"{host} Prometheus={prom_status}")
        report.append({"hostname": host, "prometheus": prom_status, "policy_ref": asset["policy_ref"], "ports": port_results})

    status = "warning" if any("unreachable" in n or "DOWN" in n for n in notes) else "ok"
    summary_text = f"Checked {checked} scoped target ports across {len(report)} hosts. " + (
        "; ".join(notes[:6]) if notes else "All targets healthy."
    )
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "infra_posture_review",
            "cadence": "every 12h",
            "status": status,
            "items_checked": checked,
            "findings_count": findings,
            "summary": summary_text,
            "caller": "cyberflight-workflow",
        },
    )
    _workflow_state["last_infra_review"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {"job": "infra_posture_review", "status": status, "checked": checked, "findings": findings, "hosts": report, "summary": summary_text}


async def run_expiry_governance_check() -> Dict[str, Any]:
    """Check active Risk Acceptances expiring within 30 days (no noisy SOC paging)."""
    reg = await _mcp_get("/tools/get_risk_register", {"caller": "cyberflight-workflow"})
    expiring = reg.get("expiring_acceptances", [])
    soon = [e for e in expiring if int(e.get("days_remaining", 999)) <= 30]
    summary_text = (
        f"Reviewed {len(expiring)} risk acceptances; {len(soon)} expiring within 30d: "
        + (", ".join(f"{e['risk_id']}/{e['policy_ref']} ({e['days_remaining']}d left)" for e in soon) if soon else "none")
    )
    status = "warning" if soon else "ok"
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "acceptance_expiry_check",
            "cadence": "every 24h",
            "status": status,
            "items_checked": len(expiring),
            "findings_count": len(soon),
            "summary": summary_text,
            "caller": "cyberflight-workflow",
        },
    )
    _workflow_state["last_expiry_check"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {"job": "acceptance_expiry_check", "status": status, "expiring_30d": soon, "summary": summary_text}


async def workflow_scheduler_loop() -> None:
    """Periodic background scheduler for CVE/KEV, infra posture, and acceptance expiry jobs."""
    await asyncio.sleep(25)
    last_cve = 0.0
    last_infra = 0.0
    last_expiry = 0.0
    while True:
        now = time.time()
        try:
            if now - last_cve >= 6 * 3600:
                await run_cve_kev_sweep()
                last_cve = now
        except Exception as e:
            print(f"cve_kev_sweep error: {e}", flush=True)
        try:
            if now - last_infra >= 12 * 3600:
                await run_infra_posture_review()
                last_infra = now
        except Exception as e:
            print(f"infra_posture_review error: {e}", flush=True)
        try:
            if now - last_expiry >= 24 * 3600:
                await run_expiry_governance_check()
                last_expiry = now
        except Exception as e:
            print(f"acceptance_expiry_check error: {e}", flush=True)
        await asyncio.sleep(60)
