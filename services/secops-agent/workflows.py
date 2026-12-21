"""Scheduled CyberFlight SecOps Workflows:
1. Authoritative CVE & CISA KEV sweep (+ OSV.dev, Red Hat, Ubuntu USN, MSRC, NVD 2.0 CVSS enrichment)
   with severity-gated Living Risk Register & DFIR-IRIS escalation for live unaccepted KEV hits
2. Non-destructive scoped infrastructure & banner posture review (lab targets only)
3. Daily risk-acceptance expiry governance check
4. Daily Graylog + Prometheus telemetry freshness check
5. Weekly non-destructive vulnerability scan (Nuclei + safe Python probes)
6. Monthly risk posture & guardrail audit digest (persisted in Postgres digest_reports)
"""
import asyncio
import ipaddress
import json
import os
import re
import socket
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import httpx

from scanner import scan_lab_targets
from cve_evaluator import run_cve_evaluation_and_ticketing, run_sla_monitor

MCP_URL = os.environ.get("MCP_URL", "http://cyberflight-mcp:8100").rstrip("/")
MCP_API_TOKEN = os.environ.get("MCP_API_TOKEN", "").strip()
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
INVENTORY_PORT = int(os.environ.get("INVENTORY_PORT", "9101"))
HIGH_VALUE_PKG_TOKENS = (
    "openssl", "openssh", "sudo", "glibc", "libc6", "curl", "bash", "zlib",
    "python", "systemd", "kernel", "linux-image", "postgresql", "php", "tomcat",
    "java", "openjdk", "nginx", "httpd", "apache2", "rsyslog", "exim", "postfix",
)
OSV_SUPPORTED_ECOSYSTEMS = {
    "Ubuntu:22.04", "Ubuntu:24.04", "Ubuntu:20.04", "Debian:11", "Debian:12", "Debian:13",
    "Maven", "Rocky Linux:9", "Rocky Linux:8", "AlmaLinux:9", "Red Hat",
}
INVENTORY_HOSTS_FILE = os.environ.get("INVENTORY_HOSTS_FILE", "/app/inventory-hosts.json")


def _load_inventory_hosts() -> List[Dict[str, Any]]:
    """Load dynamic enrolled fleet from JSON mount, falling back to ASSET_PROFILES."""
    try:
        if os.path.isfile(INVENTORY_HOSTS_FILE):
            with open(INVENTORY_HOSTS_FILE, "r") as f:
                data = json.load(f)
            if isinstance(data, list) and data:
                out: List[Dict[str, Any]] = []
                for item in data:
                    if not isinstance(item, dict) or not item.get("hostname") or not item.get("ip"):
                        continue
                    out.append(
                        {
                            "hostname": str(item["hostname"]).strip(),
                            "short_id": re.sub(r"[^A-Z0-9]", "", str(item["hostname"]).upper())[:12],
                            "ip": str(item["ip"]).strip(),
                            "environment": str(item.get("environment") or "infra").strip(),
                            "policy_ref": str(item.get("policy_ref") or "").strip(),
                            "default_posture": "accepted_compensated" if item.get("policy_ref") else "unaccepted",
                            "scan_enabled": bool(item.get("scan_enabled", False)),
                        }
                    )
                if out:
                    return out
    except Exception as e:
        print(f"inventory-hosts load warning: {e}", flush=True)
    fallback: List[Dict[str, Any]] = []
    for a in ASSET_PROFILES:
        fallback.append(
            {
                "hostname": a["hostname"],
                "short_id": a["short_id"],
                "ip": os.environ.get(a["ip_env"], "").strip(),
                "environment": "lab-target",
                "policy_ref": a["policy_ref"],
                "default_posture": a["default_posture"],
                "scan_enabled": True,
            }
        )
    return fallback
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REDHAT_CVE_URL = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
UBUNTU_USN_URL = "https://ubuntu.com/security/notices.json"
MSRC_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"

ASSET_PROFILES = [
    {
        "hostname": "lab-legacy-centos7",
        "short_id": "CENTOS7",
        "ip_env": "TARGET_CENTOS7_IP",
        "products": [("linux", "kernel"), ("openbsd", "openssh"), ("openssl", "openssl"), ("sudo", "sudo"), ("centos", "centos")],
        "policy_ref": "",
        "default_posture": "unaccepted",
        "ports": [(22, "ssh"), (9100, "http")],
    },
    {
        "hostname": "lab-app-rocky9",
        "short_id": "ROCKY9",
        "ip_env": "TARGET_ROCKY9_IP",
        "products": [("apache", "tomcat"), ("apache", "log4j")],
        "policy_ref": "RA-2026-001",
        "default_posture": "accepted_compensated",
        "ports": [(22, "ssh"), (8088, "http"), (9100, "http")],
    },
    {
        "hostname": "lab-db-ubuntu22",
        "short_id": "UBUNTU22",
        "ip_env": "TARGET_UBUNTU22_IP",
        "products": [("php", "php"), ("postgresql", "postgresql")],
        "policy_ref": "RA-2026-002",
        "default_posture": "accepted_compensated",
        "ports": [(22, "ssh"), (8089, "http"), (9100, "http")],
    },
    {
        "hostname": "lab-legacy-win10",
        "short_id": "WIN10",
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
    "last_telemetry_check": None,
    "last_vuln_scan": None,
    "last_monthly_digest": None,
    "last_inventory_sync": None,
}

_llm_callback: Optional[Callable[[List[Dict[str, str]], int], Awaitable[Tuple[Optional[str], str]]]] = None


def set_llm_callback(cb: Callable[[List[Dict[str, str]], int], Awaitable[Tuple[Optional[str], str]]]) -> None:
    global _llm_callback
    _llm_callback = cb


def _mcp_headers() -> Dict[str, str]:
    return {"Authorization": f"Bearer {MCP_API_TOKEN}"} if MCP_API_TOKEN else {}


async def _mcp_get(path: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=20) as client:
        r = await client.get(f"{MCP_URL}{path}", params=params or {"caller": "cyberflight-workflow"}, headers=_mcp_headers())
        r.raise_for_status()
        return r.json()


async def _mcp_post(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=25) as client:
        r = await client.post(f"{MCP_URL}{path}", json=payload, headers=_mcp_headers())
        r.raise_for_status()
        return r.json()


def _severity_from_cvss(score: Optional[float], fallback: str = "High") -> str:
    if score is None:
        return fallback
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def _extract_nvd_cvss(cve_item: Dict[str, Any]) -> Optional[float]:
    metrics = cve_item.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        entries = metrics.get(key) or []
        if entries and isinstance(entries[0], dict):
            score = (entries[0].get("cvssData") or {}).get("baseScore")
            if score is not None:
                try:
                    return round(float(score), 1)
                except (ValueError, TypeError):
                    pass
    return None


async def _fetch_nvd_cvss(client: httpx.AsyncClient, cve_id: str) -> Optional[float]:
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cve_id):
        return None
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    try:
        r = await client.get(NVD_CVE_URL, params={"cveId": cve_id}, headers=headers)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
        if vulns:
            return _extract_nvd_cvss(vulns[0].get("cve") or {})
    except Exception:
        return None
    return None


async def _resolve_policy_posture(asset: Dict[str, Any]) -> str:
    posture = asset["default_posture"]
    policy_ref = asset["policy_ref"]
    if policy_ref:
        try:
            rag = await _mcp_post(
                "/tools/search_policies",
                {"query": f"{asset['hostname']} {policy_ref} compensating controls", "top_k": 1, "caller": "cyberflight-workflow"},
            )
            if rag.get("results") and policy_ref.lower() in rag["results"][0].get("doc_path", "").lower():
                posture = "accepted_compensated"
        except Exception:
            pass
    return posture


async def run_cve_kev_sweep() -> Dict[str, Any]:
    """Pull CISA KEV + OSV.dev + Red Hat + Ubuntu USN + MSRC, enrich via NVD 2.0, escalate live unaccepted KEV hits."""
    checked = 0
    recorded = 0
    enriched = 0
    escalated_hosts: List[str] = []
    errors: List[str] = []
    kev_vulns: List[Dict[str, Any]] = []
    recorded_items: List[Dict[str, Any]] = []

    # Read current fleet health for severity-gated IRIS escalation
    prom_map: Dict[str, str] = {}
    try:
        fleet = await _mcp_get("/tools/get_fleet_health", {"caller": "cyberflight-workflow"})
        prom_map = {t["hostname"]: t["status"] for t in fleet.get("targets", [])}
    except Exception:
        pass

    async def record_item(item: Dict[str, Any]) -> None:
        nonlocal recorded
        await _mcp_post("/tools/record_cve_finding", {**item, "caller": "cyberflight-workflow"})
        recorded += 1
        recorded_items.append(item)

    # 1. CISA KEV catalog
    try:
        async with httpx.AsyncClient(timeout=25) as client:
            r = await client.get(CISA_KEV_URL)
            r.raise_for_status()
            kev_vulns = r.json().get("vulnerabilities", [])
            checked += len(kev_vulns)
    except Exception as e:
        errors.append(f"CISA KEV fetch failed: {type(e).__name__}")

    kev_vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)

    for asset in ASSET_PROFILES:
        host = asset["hostname"]
        posture = await _resolve_policy_posture(asset)
        policy_ref = asset["policy_ref"]

        hits_for_host = 0
        host_kev_hits: List[Dict[str, Any]] = []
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
            item = {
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
            }
            await record_item(item)
            host_kev_hits.append(item)
            hits_for_host += 1
            if hits_for_host >= 3:
                break

        # Severity-gated escalation: ONLY unaccepted KEV hits on live (UP) hosts open IRIS + escalate risks
        if host_kev_hits and not policy_ref and prom_map.get(host) == "UP":
            short = asset["short_id"]
            risk_id = f"RISK-KEV-{short}"
            alert_key = f"kev-escalation:{host}"
            top_cves = ", ".join(h["cve_id"] for h in host_kev_hits[:3])
            desc = (
                f"### Automated CISA KEV Escalation\n"
                f"Live unaccepted asset `{host}` matched {len(host_kev_hits)} CISA KEV entry(ies): {top_cves}.\n\n"
                f"No active Risk Acceptance (`RA-*`) covers this asset. Verify exposure and prioritize patching or isolation."
            )
            try:
                iris_res = await _mcp_post(
                    "/tools/create_iris_case",
                    {
                        "title": f"[Critical] {host}: Unaccepted CISA KEV Exposure ({host_kev_hits[0]['cve_id']})",
                        "description": desc,
                        "soc_id": f"KEV-{short}",
                        "severity": "Critical",
                        "asset_hostname": host,
                        "policy_ref": "",
                        "rule_id": "CVE-KEV-ESCALATION",
                        "risk_id": risk_id,
                        "alert_key": alert_key,
                        "caller": "cyberflight-workflow",
                    },
                )
                await _mcp_post(
                    "/tools/upsert_risk",
                    {
                        "risk_id": risk_id,
                        "asset_hostname": host,
                        "title": f"Unaccepted CISA KEV Exposure on {host} ({top_cves})",
                        "category": "Vulnerability / KEV",
                        "inherent_likelihood": 4,
                        "inherent_impact": 5,
                        "residual_likelihood": 4,
                        "residual_impact": 5,
                        "status": "escalated",
                        "policy_ref": "",
                        "graylog_query": f"source:{host}",
                        "iris_case_id": iris_res.get("case_id", ""),
                        "iris_case_url": iris_res.get("case_url", ""),
                        "evidence_summary": f"Matched live CISA KEV: {top_cves} (Prometheus={prom_map.get(host)}).",
                        "caller": "cyberflight-workflow",
                    },
                )
                escalated_hosts.append(f"{host} (IRIS #{iris_res.get('case_id') or 'skipped'}, {iris_res.get('status')})")
            except Exception as e:
                errors.append(f"KEV escalation failed for {host}: {type(e).__name__}")

    # 2. Exact-version OSV.dev correlation using live host_packages inventory (with fallback to static legacy runtimes)
    kev_by_cve = {str(v.get("cveID", "")): v for v in kev_vulns if v.get("cveID")}
    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0, "": -1}
    pkg_counts: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def bump_pkg_vuln(h: str, p: str, e: str, s: str, n: int = 1) -> None:
        key = (h, p, e)
        cur = pkg_counts.setdefault(key, {"asset_hostname": h, "package_name": p, "ecosystem": e, "matched_cves": 0, "highest_severity": ""})
        cur["matched_cves"] += n
        if sev_rank.get(s, -1) > sev_rank.get(cur["highest_severity"], -1):
            cur["highest_severity"] = s

    exact_osv_used = False
    try:
        inv = await _mcp_get("/tools/get_host_inventory", {"limit": 1500, "caller": "cyberflight-workflow"})
        all_pkgs = inv.get("packages") or []
        if all_pkgs:
            exact_osv_used = True
            pkgs_by_host: Dict[str, List[Dict[str, Any]]] = {}
            for pk in all_pkgs:
                pkgs_by_host.setdefault(pk["asset_hostname"], []).append(pk)

            async with httpx.AsyncClient(timeout=20) as client:
                for asset in _load_inventory_hosts():
                    host = asset["hostname"]
                    host_pkgs = pkgs_by_host.get(host) or []
                    if not host_pkgs:
                        continue
                    posture = await _resolve_policy_posture(asset)
                    policy_ref = asset["policy_ref"]

                    # Cross-match KEV vendor/product hits onto matching installed packages
                    for h in [r for r in recorded_items if r["asset_hostname"] == host and r.get("in_cisa_kev")]:
                        comp_low = (h.get("component") or "").lower()
                        for pk in host_pkgs:
                            pn = pk["package_name"].lower()
                            if (
                                ("openssl" in comp_low and pn.startswith("openssl"))
                                or ("openssh" in comp_low and pn.startswith("openssh"))
                                or ("sudo" in comp_low and pn == "sudo")
                                or ("kernel" in comp_low and (pn == "kernel" or pn.startswith("linux-image")))
                                or ("php" in comp_low and (pn == "php" or pn.startswith("php7")))
                                or ("tomcat" in comp_low and "tomcat" in pn)
                                or ("postgresql" in comp_low and pn.startswith("postgresql"))
                            ):
                                bump_pkg_vuln(host, pk["package_name"], pk["ecosystem"], h["severity"], 1)

                    # Query OSV.dev querybatch on exact versions of running + security-relevant packages
                    candidates = []
                    for pk in host_pkgs:
                        eco = pk.get("ecosystem") or ""
                        if eco not in OSV_SUPPORTED_ECOSYSTEMS:
                            continue
                        pn_low = pk["package_name"].lower()
                        if pk.get("is_running") or any(tok in pn_low for tok in HIGH_VALUE_PKG_TOKENS):
                            candidates.append(pk)
                    candidates = candidates[:40]
                    if not candidates:
                        continue
                    queries = [
                        {"package": {"name": pk["package_name"], "ecosystem": pk["ecosystem"]}, "version": pk["version"]}
                        for pk in candidates
                    ]
                    r = await client.post(OSV_QUERYBATCH_URL, json={"queries": queries})
                    if r.status_code != 200:
                        continue
                    results = r.json().get("results") or []
                    checked += len(candidates)
                    detailed_saved = 0
                    for pk, res in zip(candidates, results):
                        vulns = (res or {}).get("vulns") or []
                        if not vulns:
                            continue
                        # Count exact matches on the package row immediately
                        match_count = len(vulns)
                        base_sev = "High" if posture == "unaccepted" else "High"
                        bump_pkg_vuln(host, pk["package_name"], pk["ecosystem"], base_sev, match_count)
                        # Fetch full advisory details for top 4 hits per host
                        if detailed_saved < 4:
                            for vstub in vulns[:2]:
                                if detailed_saved >= 4:
                                    break
                                vid = vstub.get("id") or ""
                                if not vid:
                                    continue
                                try:
                                    vr = await client.get(f"{OSV_VULN_URL}/{vid}")
                                    if vr.status_code != 200:
                                        continue
                                    ov = vr.json()
                                    aliases = ov.get("aliases") or []
                                    cve = next((a for a in aliases if a.startswith("CVE-")), vid)
                                    in_kev = cve in kev_by_cve
                                    sev_val = "Critical" if (in_kev and posture == "unaccepted") else "High"
                                    await record_item(
                                        {
                                            "cve_id": cve,
                                            "source_feed": "OSV-Exact",
                                            "asset_hostname": host,
                                            "component": f"{pk['package_name']} {pk['version']}"[:80],
                                            "severity": sev_val,
                                            "cvss_score": None,
                                            "in_cisa_kev": in_kev,
                                            "policy_ref": policy_ref,
                                            "risk_posture": posture,
                                            "summary": f"[Exact pkg: {pk['package_name']}={pk['version']} ({pk['ecosystem']})] {(ov.get('summary') or ov.get('details', ''))[:550]}",
                                            "advisory_url": f"https://osv.dev/vulnerability/{vid}",
                                        }
                                    )
                                    detailed_saved += 1
                                except Exception:
                                    continue
            if pkg_counts:
                await _mcp_post(
                    "/tools/update_package_cve_counts",
                    {"items": list(pkg_counts.values()), "caller": "cyberflight-workflow"},
                )
    except Exception as e:
        errors.append(f"OSV exact-version correlation warning: {type(e).__name__}")

    # Fallback static OSV.dev checks if host inventory hasn't been synced yet
    if not exact_osv_used:
        osv_targets = [
            ("lab-app-rocky9", "org.apache.tomcat:tomcat-catalina", "Maven", "8.5.75", "RA-2026-001"),
            ("lab-db-ubuntu22", "php", "Debian:11", "7.4.33", "RA-2026-002"),
        ]
        for host, pkg, eco, ver, pref in osv_targets:
            try:
                async with httpx.AsyncClient(timeout=15) as client:
                    r = await client.post(OSV_QUERY_URL, json={"package": {"name": pkg, "ecosystem": eco}, "version": ver})
                    r.raise_for_status()
                    osv_vulns = r.json().get("vulns", [])
                    checked += len(osv_vulns)
                    for ov in osv_vulns[:2]:
                        aliases = ov.get("aliases") or []
                        cve = next((a for a in aliases if a.startswith("CVE-")), ov.get("id", ""))
                        if not cve:
                            continue
                        await record_item(
                            {
                                "cve_id": cve,
                                "source_feed": "OSV.dev",
                                "asset_hostname": host,
                                "component": f"{pkg} {ver}"[:80],
                                "severity": "High",
                                "cvss_score": None,
                                "in_cisa_kev": False,
                                "policy_ref": pref,
                                "risk_posture": "accepted_compensated",
                                "summary": (ov.get("summary") or ov.get("details", ""))[:650],
                                "advisory_url": f"https://osv.dev/vulnerability/{ov.get('id', cve)}",
                            }
                        )
            except Exception as e:
                errors.append(f"OSV.dev ({pkg}) warning: {type(e).__name__}")

    # 3. Red Hat Security Data API (Rocky/CentOS ecosystem errata)
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            for pkg, host, pref, posture in [
                ("openssl", "lab-legacy-centos7", "", "unaccepted"),
                ("tomcat", "lab-app-rocky9", "RA-2026-001", "accepted_compensated"),
            ]:
                r = await client.get(REDHAT_CVE_URL, params={"per_page": 2, "package": pkg, "severity": "important"})
                if r.status_code == 200:
                    rh_items = r.json() if isinstance(r.json(), list) else []
                    checked += len(rh_items)
                    for item in rh_items[:2]:
                        cve_id = item.get("CVE") or ""
                        if not cve_id:
                            continue
                        cvss_raw = item.get("cvss3_score")
                        cvss_val = None
                        if cvss_raw not in (None, ""):
                            try:
                                cvss_val = round(float(cvss_raw), 1)
                            except (ValueError, TypeError):
                                cvss_val = None
                        sev_str = _severity_from_cvss(cvss_val, "High")
                        desc = item.get("bugzilla_description") or f"Red Hat advisory for {pkg} ({cve_id})"
                        await record_item(
                            {
                                "cve_id": cve_id,
                                "source_feed": "RedHat",
                                "asset_hostname": host,
                                "component": f"rhel/{pkg}",
                                "severity": sev_str,
                                "cvss_score": cvss_val,
                                "in_cisa_kev": False,
                                "policy_ref": pref,
                                "risk_posture": posture,
                                "summary": f"[Red Hat {item.get('severity', '')}] {desc}"[:850],
                                "advisory_url": f"https://access.redhat.com/security/cve/{cve_id}",
                            }
                        )
    except Exception as e:
        errors.append(f"Red Hat feed warning: {type(e).__name__}")

    # 4. Ubuntu Security Notices (USN) for jammy (lab-db-ubuntu22)
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(UBUNTU_USN_URL, params={"limit": 15, "release": "jammy"})
            if r.status_code == 200:
                notices = r.json().get("notices", [])
                checked += len(notices)
                matched = 0
                for n in notices:
                    blob = f"{n.get('title', '')} {n.get('description', '')} {n.get('summary', '')}".lower()
                    if not any(k in blob for k in ("php", "postgresql", "openssl", "openssh", "linux")):
                        continue
                    usn_id = n.get("id") or ""
                    if not usn_id:
                        continue
                    cves = [c.get("id", "") for c in (n.get("cves") or []) if isinstance(c, dict) and c.get("id")]
                    summary = f"{n.get('title', '')} — {n.get('summary') or n.get('description', '')}"
                    if cves:
                        summary = f"{summary} (CVEs: {', '.join(cves[:4])})"
                    await record_item(
                        {
                            "cve_id": usn_id,
                            "source_feed": "Ubuntu-USN",
                            "asset_hostname": "lab-db-ubuntu22",
                            "component": "ubuntu-22.04-jammy",
                            "severity": "Medium",
                            "cvss_score": None,
                            "in_cisa_kev": False,
                            "policy_ref": "RA-2026-002",
                            "risk_posture": "accepted_compensated",
                            "summary": summary[:850],
                            "advisory_url": f"https://ubuntu.com/security/notices/{usn_id}",
                        }
                    )
                    matched += 1
                    if matched >= 2:
                        break
    except Exception as e:
        errors.append(f"Ubuntu USN warning: {type(e).__name__}")

    # 5. Microsoft MSRC monthly security update feed (lab-legacy-win10)
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(MSRC_UPDATES_URL, headers={"Accept": "application/json"})
            if r.status_code == 200:
                updates = (r.json().get("value") or [])
                checked += len(updates)
                updates.sort(key=lambda u: str(u.get("CurrentReleaseDate", "")), reverse=True)
                if updates:
                    latest = updates[0]
                    mid = latest.get("ID") or ""
                    if mid:
                        rel_date = str(latest.get("CurrentReleaseDate", ""))[:10]
                        await record_item(
                            {
                                "cve_id": f"MSRC-{mid}",
                                "source_feed": "MSRC",
                                "asset_hostname": "lab-legacy-win10",
                                "component": "Microsoft Windows Update Rollup",
                                "severity": "High",
                                "cvss_score": None,
                                "in_cisa_kev": False,
                                "policy_ref": "",
                                "risk_posture": "unaccepted",
                                "summary": f"{latest.get('DocumentTitle', 'MSRC Security Updates')} (released {rel_date}) — track EOL Windows 10 exposure against monthly patch cycle.",
                                "advisory_url": f"https://msrc.microsoft.com/update-guide/releaseNote/{mid}",
                            }
                        )
    except Exception as e:
        errors.append(f"MSRC warning: {type(e).__name__}")

    # 6. NVD CVE 2.0 API CVSS enrichment (up to 5 CVE-* entries lacking CVSS per sweep)
    try:
        existing_wf = await _mcp_get("/tools/get_workflow_summary", {"caller": "cyberflight-workflow"})
        candidates = [
            c
            for c in (existing_wf.get("cves") or [])
            if c.get("cvss_score") is None and re.match(r"^CVE-\d{4}-\d{4,}$", str(c.get("cve_id", "")))
        ]
        # Prefer KEV matches first
        candidates.sort(key=lambda x: (0 if x.get("in_cisa_kev") else 1, str(x.get("cve_id", ""))))
        async with httpx.AsyncClient(timeout=12) as client:
            for idx, cand in enumerate(candidates[:5]):
                if idx > 0 and not NVD_API_KEY:
                    await asyncio.sleep(0.7)
                score = await _fetch_nvd_cvss(client, cand["cve_id"])
                if score is None:
                    continue
                new_sev = cand.get("severity", "High")
                if cand.get("risk_posture") == "unaccepted":
                    new_sev = _severity_from_cvss(score, new_sev)
                await _mcp_post(
                    "/tools/record_cve_finding",
                    {
                        "cve_id": cand["cve_id"],
                        "source_feed": cand["source_feed"],
                        "asset_hostname": cand["asset_hostname"],
                        "component": cand["component"],
                        "severity": new_sev,
                        "cvss_score": score,
                        "in_cisa_kev": bool(cand.get("in_cisa_kev")),
                        "policy_ref": cand.get("policy_ref") or "",
                        "risk_posture": cand.get("risk_posture") or "unaccepted",
                        "summary": cand.get("summary") or "",
                        "advisory_url": cand.get("advisory_url") or "",
                        "caller": "cyberflight-workflow",
                    },
                )
                enriched += 1
    except Exception as e:
        errors.append(f"NVD enrichment warning: {type(e).__name__}")

    status = "error" if (recorded == 0 and errors) else ("warning" if errors else "ok")
    summary_text = (
        f"Checked {checked} entries across CISA KEV, OSV.dev, Red Hat, Ubuntu USN & MSRC; "
        f"recorded {recorded} findings, NVD CVSS-enriched {enriched}."
        + (f" Escalated: {', '.join(escalated_hosts)}." if escalated_hosts else "")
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
    eval_result = None
    try:
        eval_result = await run_cve_evaluation_and_ticketing(backfill_mode=False)
    except Exception as e:
        print(f"cve_evaluation_ticketing auto-run error: {e}", flush=True)
    return {
        "job": "cve_kev_sweep",
        "status": status,
        "checked": checked,
        "recorded": recorded,
        "enriched": enriched,
        "escalated": escalated_hosts,
        "ticketing": eval_result,
        "summary": summary_text,
    }


def _grab_banner(ip: str, port: int, kind: str) -> str:
    try:
        with socket.create_connection((ip, port), timeout=2.0) as s:
            s.settimeout(2.0)
            if kind == "ssh":
                data = s.recv(128).decode("utf-8", errors="replace").strip()
                return data[:80] if data else "open (no banner)"
            if kind == "http":
                s.sendall(b"GET / HTTP/1.0\r\nHost: lab\r\n\r\n")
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
            elif any(tok in banner.lower() for tok in ("apache-coyote", "php/7.4", "openssh_7.", "basehttp")):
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


async def run_telemetry_freshness_check() -> Dict[str, Any]:
    """Daily check comparing Prometheus UP/DOWN vs. Graylog 24h log ingestion per target."""
    fleet = await _mcp_get("/tools/get_fleet_health", {"caller": "cyberflight-workflow"})
    prom_map = {t["hostname"]: t["status"] for t in fleet.get("targets", [])}

    results: List[Dict[str, Any]] = []
    silent_hosts: List[str] = []
    down_hosts: List[str] = []

    enrolled = _load_inventory_hosts()
    for asset in enrolled:
        host = asset["hostname"]
        prom_st = prom_map.get(host, "UNKNOWN")
        msg_count = 0
        last_ts = None
        err_note = ""
        try:
            gl = await _mcp_post(
                "/tools/query_graylog",
                {
                    "query": f"source:{host}",
                    "range_seconds": 86400,
                    "limit": 5,
                    "caller": "cyberflight-workflow",
                },
            )
            msg_count = int(gl.get("total_results", 0))
            msgs = gl.get("messages") or []
            if msgs:
                last_ts = msgs[0].get("timestamp") or None
        except Exception as e:
            err_note = f"Graylog query error: {type(e).__name__}"

        if err_note:
            st = "degraded"
            notes = err_note
        elif prom_st == "UP" and msg_count > 0:
            st = "healthy"
            notes = f"Active: {msg_count} logs in last 24h."
        elif prom_st == "UP" and msg_count == 0:
            st = "silent_shipper"
            notes = "Prometheus UP but zero Graylog messages received in last 24h."
            silent_hosts.append(host)
            # Only auto-create RISK-TEL-* for lab-target hosts to avoid noise on infra during rollout
            if asset.get("environment") == "lab-target":
                try:
                    await _mcp_post(
                        "/tools/upsert_risk",
                        {
                            "risk_id": f"RISK-TEL-{asset['short_id']}",
                            "asset_hostname": host,
                            "title": f"Silent Graylog Log Shipper on {host}",
                            "category": "Telemetry Gap",
                            "inherent_likelihood": 3,
                            "inherent_impact": 4,
                            "residual_likelihood": 3,
                            "residual_impact": 4,
                            "status": "unaccepted",
                            "policy_ref": "",
                            "graylog_query": f"source:{host}",
                            "evidence_summary": f"Prometheus reports {host} UP, but Graylog received 0 logs in 24h.",
                            "caller": "cyberflight-workflow",
                        },
                    )
                except Exception:
                    pass
        elif prom_st == "DOWN":
            st = "host_down"
            notes = f"Host powered off/unreachable (Graylog 24h count={msg_count})."
            down_hosts.append(host)
        else:
            st = "degraded"
            notes = f"Prometheus={prom_st}, Graylog 24h count={msg_count}."

        await _mcp_post(
            "/tools/record_telemetry_health",
            {
                "asset_hostname": host,
                "prometheus_status": prom_st,
                "graylog_msg_count_24h": msg_count,
                "last_log_timestamp": last_ts,
                "status": st,
                "notes": notes,
                "caller": "cyberflight-workflow",
            },
        )
        results.append({"hostname": host, "prometheus": prom_st, "logs_24h": msg_count, "last_log": last_ts, "status": st})

    status = "warning" if (silent_hosts or down_hosts) else "ok"
    summary_text = (
        f"Checked {len(results)} hosts: "
        f"{sum(1 for r in results if r['status'] == 'healthy')} healthy, "
        f"{len(silent_hosts)} silent_shipper"
        + (f" ({', '.join(silent_hosts)})" if silent_hosts else "")
        + f", {len(down_hosts)} host_down"
        + (f" ({', '.join(down_hosts)})" if down_hosts else "")
        + "."
    )
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "telemetry_freshness_check",
            "cadence": "every 24h",
            "status": status,
            "items_checked": len(results),
            "findings_count": len(silent_hosts) + len(down_hosts),
            "summary": summary_text,
            "caller": "cyberflight-workflow",
        },
    )
    _workflow_state["last_telemetry_check"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {"job": "telemetry_freshness_check", "status": status, "hosts": results, "summary": summary_text}


async def run_vuln_scan() -> Dict[str, Any]:
    """Weekly strictly non-destructive vulnerability scan (Nuclei + safe Python probes)."""
    fleet = await _mcp_get("/tools/get_fleet_health", {"caller": "cyberflight-workflow"})
    prom_map = {t["hostname"]: t["status"] for t in fleet.get("targets", [])}

    scan_res = await scan_lab_targets(ASSET_PROFILES)
    findings = scan_res.get("findings") or []

    # Cache RAGD posture resolution per host
    posture_cache: Dict[str, str] = {}
    high_crit_by_host: Dict[str, List[Dict[str, Any]]] = {}

    for f in findings:
        host = f["asset_hostname"]
        if host not in posture_cache:
            asset = next((a for a in ASSET_PROFILES if a["hostname"] == host), None)
            posture_cache[host] = await _resolve_policy_posture(asset) if asset else f["risk_posture"]
        if f["severity"] != "Info":
            f["risk_posture"] = posture_cache[host]
        await _mcp_post("/tools/record_vuln_finding", {**f, "caller": "cyberflight-workflow"})
        if f["severity"] in {"High", "Critical"} and f["risk_posture"] == "unaccepted" and prom_map.get(host) == "UP":
            high_crit_by_host.setdefault(host, []).append(f)

    # Consolidate unaccepted High/Critical findings per live host into Living Risk Register
    for host, host_findings in high_crit_by_host.items():
        asset = next((a for a in ASSET_PROFILES if a["hostname"] == host), None)
        if not asset:
            continue
        short = asset["short_id"]
        titles = "; ".join(f["title"] for f in host_findings[:3])
        is_crit = any(f["severity"] == "Critical" for f in host_findings)
        await _mcp_post(
            "/tools/upsert_risk",
            {
                "risk_id": f"RISK-SCAN-{short}",
                "asset_hostname": host,
                "title": f"Safe Scan Findings on {host} ({len(host_findings)} High/Critical)",
                "category": "Vulnerability Scan",
                "inherent_likelihood": 4,
                "inherent_impact": 5 if is_crit else 4,
                "residual_likelihood": 4,
                "residual_impact": 5 if is_crit else 4,
                "status": "unaccepted",
                "policy_ref": "",
                "graylog_query": f"source:{host}",
                "evidence_summary": f"Scanner={scan_res['scanner']}: {titles[:700]}",
                "caller": "cyberflight-workflow",
            },
        )

    high_crit_total = sum(1 for f in findings if f["severity"] in {"High", "Critical"})
    status = "warning" if high_crit_total > 0 else "ok"
    summary_text = (
        f"Scanner={scan_res['scanner']}: scanned {scan_res['hosts_scanned']} hosts / {scan_res['ports_checked']} ports, "
        f"recorded {len(findings)} findings ({high_crit_total} High/Critical)."
        + (f" Notes: {'; '.join(scan_res['notes'][:3])}" if scan_res.get("notes") else "")
    )
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "vuln_scan_sweep",
            "cadence": "every 7d",
            "status": status,
            "items_checked": scan_res["ports_checked"],
            "findings_count": len(findings),
            "summary": summary_text,
            "caller": "cyberflight-workflow",
        },
    )
    _workflow_state["last_vuln_scan"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {
        "job": "vuln_scan_sweep",
        "status": status,
        "scanner": scan_res["scanner"],
        "nuclei_available": scan_res["nuclei_available"],
        "hosts_scanned": scan_res["hosts_scanned"],
        "findings_count": len(findings),
        "high_crit_count": high_crit_total,
        "summary": summary_text,
    }


async def run_monthly_digest() -> Dict[str, Any]:
    """Generate and persist monthly risk posture, IRIS case, CVE/scan, telemetry, and audit digest."""
    period = time.strftime("%Y-%m", time.gmtime())
    reg = await _mcp_get("/tools/get_risk_register", {"caller": "cyberflight-workflow"})
    stats = await _mcp_get("/tools/get_digest_stats", {"caller": "cyberflight-workflow"})
    wf = await _mcp_get("/tools/get_workflow_summary", {"caller": "cyberflight-workflow"})
    iris_data = await _mcp_get("/tools/list_iris_cases", {"caller": "cyberflight-workflow"})

    rs = reg.get("summary") or {}
    ws = wf.get("summary") or {}
    a30 = stats.get("audit_30d") or {}
    rt = stats.get("risk_trend_30d") or {}
    expiring = reg.get("expiring_acceptances") or []
    telemetry_rows = stats.get("telemetry") or []
    cve_feeds = stats.get("cve_by_feed") or []
    jobs_30d = stats.get("jobs_30d") or []

    open_risks = int(rs.get("open_risks") or 0)
    open_crit = int(rs.get("open_critical") or 0)
    open_high = int(rs.get("open_high") or 0)
    accepted = int(rs.get("accepted_risks") or 0)
    avg_inh = float(rs["avg_inherent_score"]) if rs.get("avg_inherent_score") is not None else None
    avg_res = float(rs["avg_residual_score"]) if rs.get("avg_residual_score") is not None else None
    iris_open = int(iris_data.get("open_cases") or rs.get("open_iris_cases") or 0)
    iris_closed = int(iris_data.get("closed_cases") or 0)
    total_cves = int(ws.get("total_cves") or 0)
    kev_matches = int(ws.get("kev_matches") or 0)
    vuln_total = int(ws.get("vuln_findings_total") or 0)
    audit_total = int(a30.get("total_calls") or 0)
    audit_san = int(a30.get("sanitized_calls") or 0)
    audit_blk = int(a30.get("blocked_calls") or 0)

    exec_summary = (
        f"For {period}, CyberFlight tracks {open_risks} open risks ({open_crit} Critical, {open_high} High, "
        f"{accepted} accepted with compensating controls; avg inherent {avg_inh} → residual {avg_res}). "
        f"DFIR-IRIS shows {iris_open} open and {iris_closed} closed case(s), with {total_cves} correlated CVEs "
        f"({kev_matches} CISA KEV) and {vuln_total} non-destructive scan findings. "
        f"Over the last 30 days, guardrails logged {audit_total} tool calls ({audit_san} sanitized, {audit_blk} blocked)."
    )

    lines = [
        f"# CyberFlight SecOps & SysOps Monthly Digest — {period}",
        "",
        f"**Generated:** {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}",
        "",
        "## Executive Summary",
        exec_summary,
        "",
        "## Living Risk Register Posture",
        f"- **Open Risks:** {open_risks} ({open_crit} Critical, {open_high} High, {accepted} accepted w/ compensating controls)",
        f"- **Avg Inherent → Residual Score:** {avg_inh} → {avg_res}",
        f"- **30-Day Residual Range:** min {rt.get('min_residual')} / max {rt.get('max_residual')} ({rt.get('snapshots', 0)} history snapshots)",
        "",
        "### Expiring Risk Acceptances",
    ]
    if expiring:
        for e in expiring:
            lines.append(f"- **{e['risk_id']}** (`{e['asset_hostname']}`, `{e['policy_ref']}`): {e['days_remaining']}d remaining (owner: {e['acceptance_owner']})")
    else:
        lines.append("- None tracked.")

    lines += [
        "",
        "## DFIR-IRIS Case Summary",
        f"- **Open Cases:** {iris_open}",
        f"- **Closed Cases:** {iris_closed}",
        "",
        "## Vulnerability & Threat-Intel Feeds",
        f"- **Total Correlated Advisories:** {total_cves} ({kev_matches} CISA KEV matches, {ws.get('enriched_cves', 0)} CVSS-enriched)",
    ]
    for cf in cve_feeds:
        lines.append(f"  - `{cf['source_feed']}`: {cf['count']} ({cf['kev_count']} KEV, {cf['enriched_count']} CVSS-enriched)")
    lines.append(f"- **Non-Destructive Scan Findings:** {vuln_total} ({ws.get('vuln_findings_high_crit', 0)} High/Critical)")

    lines += ["", "## Telemetry Freshness"]
    for t in telemetry_rows:
        lines.append(f"- `{t['asset_hostname']}`: **{t['status']}** (Prometheus={t['prometheus_status']}, 24h logs={t['graylog_msg_count_24h']})")

    lines += [
        "",
        "## Guardrail Audit Activity (Last 30 Days)",
        f"- **Total Tool Calls:** {audit_total}",
        f"- **Allowed:** {a30.get('allowed_calls', 0)}",
        f"- **Sanitized (prompt-injection stripped):** {audit_san}",
        f"- **Blocked (policy denied):** {audit_blk}",
        "",
        "## Scheduled Job Executions (Last 30 Days)",
    ]
    for j in jobs_30d:
        lines.append(f"- `{j['job_name']}` ({j['status']}): {j['runs']} run(s)")

    report_md = "\n".join(lines) + "\n"
    await _mcp_post(
        "/tools/record_digest_report",
        {
            "period_label": period,
            "open_risks": open_risks,
            "open_critical": open_crit,
            "open_high": open_high,
            "accepted_risks": accepted,
            "avg_inherent_score": avg_inh,
            "avg_residual_score": avg_res,
            "iris_open_cases": iris_open,
            "iris_closed_cases": iris_closed,
            "total_cves": total_cves,
            "kev_matches": kev_matches,
            "vuln_findings_count": vuln_total,
            "audit_total_calls": audit_total,
            "audit_sanitized_calls": audit_san,
            "audit_blocked_calls": audit_blk,
            "executive_summary": exec_summary,
            "report_markdown": report_md,
            "caller": "cyberflight-workflow",
        },
    )
    summary_text = f"Stored monthly digest {period}: {open_risks} risks, {iris_open}/{iris_closed} IRIS open/closed, {total_cves} CVEs, {vuln_total} scan findings, {audit_total} audit calls."
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "monthly_posture_digest",
            "cadence": "every 30d",
            "status": "ok",
            "items_checked": open_risks + total_cves + vuln_total,
            "findings_count": open_crit + kev_matches,
            "summary": summary_text,
            "caller": "cyberflight-workflow",
        },
    )
    _workflow_state["last_monthly_digest"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {"job": "monthly_posture_digest", "status": "ok", "period": period, "summary": summary_text, "executive_summary": exec_summary}


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private and not addr.is_loopback and not addr.is_multicast
    except ValueError:
        return False


async def run_host_inventory_sync() -> Dict[str, Any]:
    """Pull read-only process & package-version snapshots (:9101) from all enrolled lab hosts."""
    enrolled = _load_inventory_hosts()
    synced_hosts: List[Dict[str, Any]] = []
    skipped_hosts: List[str] = []
    total_procs = 0
    total_pkgs = 0

    async with httpx.AsyncClient(timeout=8.0) as client:
        for asset in enrolled:
            host = asset["hostname"]
            ip = str(asset.get("ip") or "").strip()
            if not ip or not _is_private_ip(ip):
                skipped_hosts.append(f"{host}: invalid/unset IP")
                continue
            url = f"http://{ip}:{INVENTORY_PORT}/snapshot.json"
            try:
                r = await client.get(url)
                r.raise_for_status()
                snap = r.json()
            except Exception as e:
                skipped_hosts.append(f"{host}: {type(e).__name__}")
                continue

            try:
                res = await _mcp_post(
                    "/tools/sync_host_inventory",
                    {
                        "asset_hostname": host,
                        "os_name": str(snap.get("os_name") or ""),
                        "processes": snap.get("processes") or [],
                        "packages": snap.get("packages") or [],
                        "caller": "cyberflight-workflow",
                    },
                )
            except Exception as e:
                skipped_hosts.append(f"{host}: mcp {type(e).__name__}")
                continue
            p_cnt = int(res.get("processes_synced", 0))
            k_cnt = int(res.get("packages_synced", 0))
            total_procs += p_cnt
            total_pkgs += k_cnt
            synced_hosts.append({"hostname": host, "processes": p_cnt, "packages": k_cnt})

    status = "error" if not synced_hosts else ("warning" if skipped_hosts else "ok")
    summary_text = (
        f"Synced {len(synced_hosts)} host(s): {total_procs} running processes, {total_pkgs} installed packages."
        + (f" Skipped: {'; '.join(skipped_hosts)}" if skipped_hosts else "")
    )
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "host_inventory_sync",
            "cadence": "every 30m",
            "status": status,
            "items_checked": len(enrolled),
            "findings_count": len(synced_hosts),
            "summary": summary_text,
            "caller": "cyberflight-workflow",
        },
    )
    _workflow_state["last_inventory_sync"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {
        "job": "host_inventory_sync",
        "status": status,
        "hosts": synced_hosts,
        "skipped": skipped_hosts,
        "summary": summary_text,
    }


def _parse_iso_ts(val: Any) -> float:
    if not val:
        return 0.0
    try:
        s = str(val).replace("Z", "+00:00")
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0


async def workflow_scheduler_loop() -> None:
    """Smart periodic scheduler reading Postgres timestamps so quick restarts skip up-to-date jobs."""
    await asyncio.sleep(25)
    schedule = [
        ("last_inventory_sync", 30 * 60, "host_inventory_sync", run_host_inventory_sync),
        ("last_cve_sweep", 6 * 3600, "cve_kev_sweep", run_cve_kev_sweep),
        ("last_sla_check", 3600, "sla_compliance_check", run_sla_monitor),
        ("last_infra_review", 12 * 3600, "infra_posture_review", run_infra_posture_review),
        ("last_expiry_check", 24 * 3600, "acceptance_expiry_check", run_expiry_governance_check),
        ("last_telemetry_check", 24 * 3600, "telemetry_freshness_check", run_telemetry_freshness_check),
        ("last_vuln_scan", 7 * 86400, "vuln_scan_sweep", run_vuln_scan),
        ("last_monthly_digest", 30 * 86400, "monthly_posture_digest", run_monthly_digest),
    ]
    last_runs: Dict[str, float] = {k: 0.0 for k, _, _, _ in schedule}
    try:
        wf = await _mcp_get("/tools/get_workflow_summary", {"caller": "cyberflight-workflow"})
        summary = wf.get("summary") or {}
        for field, _, _, _ in schedule:
            last_runs[field] = _parse_iso_ts(summary.get(field))
    except Exception as e:
        print(f"workflow scheduler seed timestamp warning: {e}", flush=True)

    while True:
        now = time.time()
        for field, interval, label, fn in schedule:
            if now - last_runs.get(field, 0.0) >= interval:
                try:
                    await fn()
                    last_runs[field] = time.time()
                except Exception as e:
                    print(f"{label} error: {e}", flush=True)
        await asyncio.sleep(60)
