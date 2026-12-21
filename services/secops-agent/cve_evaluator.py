"""Contextual CVE evaluation, DFIR-IRIS ticketing (with Standard SecOps SLAs & tasks),
and email alerting workflow for CyberFlight SecOps.
"""
import os
import re
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from notifier import (
    format_backfill_digest_email,
    format_cve_ticket_email,
    format_sla_alert_email,
    send_email,
)

MCP_URL = os.environ.get("MCP_URL", "http://cyberflight-mcp:8100").rstrip("/")
MCP_API_TOKEN = os.environ.get("MCP_API_TOKEN", "").strip()
GRAFANA_URL = os.environ.get("GRAFANA_URL", "https://cmd.lab.rpc-cyberflight.com").rstrip("/")
GRAYLOG_URL = os.environ.get("GRAYLOG_EXTERNAL_URI", "https://logs.lab.rpc-cyberflight.com").rstrip("/")
IRIS_URL = os.environ.get("IRIS_URL", "https://iris.lab.rpc-cyberflight.com").rstrip("/")
EPSS_API_URL = "https://api.first.org/data/v1/epss"

# Standard SecOps SLAs (hours): (triage_hours, remediate_hours)
SLA_HOURS: Dict[str, Tuple[int, int]] = {
    "Critical": (24, 72),      # 24h triage / 72h remediate
    "High": (72, 336),         # 3d triage / 14d remediate
    "Medium": (168, 720),      # 7d triage / 30d remediate
    "Low": (336, 2160),        # 14d triage / 90d remediate
}

IRIS_CLASSIFICATION_VULN = 31  # vulnerable:vulnerable-service
IRIS_STATE_OPEN = 3            # Open
CANONICAL_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,})", re.I)
SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def _mcp_headers() -> Dict[str, str]:
    return {"Authorization": f"Bearer {MCP_API_TOKEN}"} if MCP_API_TOKEN else {}


async def _mcp_get(path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=25) as client:
        r = await client.get(f"{MCP_URL}{path}", params=params or {"caller": "cyberflight-ticketing"}, headers=_mcp_headers())
        r.raise_for_status()
        return r.json()


async def _mcp_post(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(f"{MCP_URL}{path}", json=payload, headers=_mcp_headers())
        r.raise_for_status()
        return r.json()


async def _record_notification(payload: Dict[str, Any]) -> Any:
    return await _mcp_post("/tools/record_alert_notification", {**payload, "caller": "cyberflight-ticketing"})


def _extract_canonical_cve(raw_id: str) -> str:
    m = CANONICAL_CVE_RE.search(raw_id or "")
    return m.group(1).upper() if m else ""


async def _fetch_epss_batch(cve_ids: List[str]) -> Dict[str, Tuple[float, float]]:
    """Fetch EPSS score & percentile from FIRST.org in chunks of 30 canonical CVE IDs."""
    canon = sorted({c for c in (_extract_canonical_cve(x) for x in cve_ids) if c})
    out: Dict[str, Tuple[float, float]] = {}
    if not canon:
        return out
    async with httpx.AsyncClient(timeout=12) as client:
        for i in range(0, len(canon), 30):
            chunk = canon[i : i + 30]
            try:
                r = await client.get(EPSS_API_URL, params={"cve": ",".join(chunk)})
                if r.status_code != 200:
                    continue
                for row in (r.json().get("data") or []):
                    cid = str(row.get("cve") or "").upper()
                    if cid:
                        out[cid] = (round(float(row.get("epss", 0)), 5), round(float(row.get("percentile", 0)), 5))
            except Exception:
                continue
    return out


def _match_host_processes(host: str, component: str, procs_by_host: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    comp_low = (component or "").lower()
    base_pkg = comp_low.split()[0] if comp_low else ""
    hits: List[Dict[str, Any]] = []
    for p in procs_by_host.get(host, []):
        pn = (p.get("package_name") or "").lower()
        cname = (p.get("process_name") or "").lower()
        if (
            (base_pkg and (base_pkg in pn or pn in base_pkg or base_pkg in cname))
            or ("tomcat" in comp_low and "legacy-tomcat" in (p.get("cmdline") or "").lower())
            or ("php" in comp_low and "legacy-partner-php" in (p.get("cmdline") or "").lower())
            or ("openssh" in comp_low and cname == "sshd")
            or ("corosync" in comp_low and cname == "corosync")
            or ("docker" in comp_low and "docker" in cname)
            or ("containerd" in comp_low and "containerd" in cname)
            or ("rsyslog" in comp_low and "rsyslog" in cname)
            or ("systemd" in comp_low and "systemd" in cname)
            or ("rpcbind" in comp_low and "rpcbind" in cname)
        ):
            hits.append(p)
    return hits


def _build_ticket_markdown(
    cve_id: str,
    soc_id: str,
    raw_sev: str,
    eff_sev: str,
    cvss: Optional[float],
    in_kev: bool,
    epss: Optional[Tuple[float, float]],
    triage_due: datetime,
    remediate_due: datetime,
    triage_hrs: int,
    remediate_hrs: int,
    findings: List[Dict[str, Any]],
    impacted_details: List[Dict[str, Any]],
    policy_refs: List[str],
    eval_summary: str,
) -> str:
    epss_text = f"{epss[0]*100:.2f}% (pct {epss[1]*100:.1f}%)" if epss else "n/a"
    primary = findings[0]
    advisory_url = next((f.get("advisory_url") for f in findings if f.get("advisory_url")), "")
    raw_summary = str(primary.get("summary") or "").strip()
    source_feeds = ", ".join(sorted({str(f.get("source_feed") or "") for f in findings if f.get("source_feed")}))
    kev_label = "**YES — Actively Exploited (CISA KEV)**" if in_kev else "No"
    policy_str = ", ".join(f"`{p}`" for p in policy_refs) if policy_refs else "None (unaccepted)"

    inh_l, inh_i = (5, 4) if (eff_sev == "Critical" or in_kev) else (4, 4)
    res_l, res_i = (2, 3) if (policy_refs and not any(f.get("risk_posture") == "unaccepted" for f in findings)) else (inh_l, inh_i)

    lines = [
        f"# [{eff_sev.upper()}{' | KEV' if in_kev else ''}{f' | CVSS {cvss}' if cvss is not None else ''}] {cve_id}",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| **CVE / Advisory ID** | `{cve_id}` |",
        f"| **SOC / Dedup ID** | `{soc_id}` |",
        f"| **Source Feed(s)** | {source_feeds} |",
        f"| **Raw Severity / CVSS** | **{raw_sev}**{f' — CVSS `{cvss}`' if cvss is not None else ''} |",
        f"| **Effective Contextual Severity** | **{eff_sev}** |",
        f"| **Exploit Status / EPSS** | {kev_label} · EPSS: `{epss_text}` |",
        f"| **Policy / Risk Acceptance** | {policy_str} |",
        f"| **SLA Triage Due ({triage_hrs}h)** | `{triage_due.strftime('%Y-%m-%d %H:%M UTC')}` |",
        f"| **SLA Remediate Due ({remediate_hrs}h)** | `{remediate_due.strftime('%Y-%m-%d %H:%M UTC')}` |",
        "",
        "## 1. Executive Summary",
        eval_summary,
        "",
        f"> **Advisory Detail:** {raw_summary}",
        "",
        "## 2. Systems & Processes Impacted",
        "| Host | Env / Criticality | Package / Component | Running? | Listening Port(s) | Policy / Posture |",
        "|---|---|---|---|---|---|",
    ]
    for d in impacted_details:
        lines.append(
            f"| `{d['host']}` | {d['env']} / {d['criticality']} | `{d['component']}` | "
            f"{'**Yes**' if d['running'] else 'Installed'} | {d['listen'] or '—'} | "
            f"{d['policy_ref'] or d['posture']} |"
        )

    host_links = "\n".join(
        f"- [{d['host']} Host Inventory]({GRAFANA_URL}/d/host-inventory?var-host={urllib.parse.quote(d['host'])}) · "
        f"[Graylog Logs]({GRAYLOG_URL}/search?q=source:{urllib.parse.quote(d['host'])})"
        for d in impacted_details
    )

    lines += [
        "",
        "## 3. Threat, Exploitability & Use-Case Evaluation",
        f"- **Active Exploitation (CISA KEV):** {'Yes — prioritize immediate verification.' if in_kev else 'Not currently listed in CISA KEV.'}",
        f"- **EPSS 30-Day Exploit Probability:** `{epss_text}`",
        f"- **Exposure Profile:** Running=`{any(d['running'] for d in impacted_details)}`, Network-Listening=`{any(bool(d['listen']) for d in impacted_details)}` across **{len(impacted_details)}** host(s).",
        f"- **Compensating Controls / Acceptance:** {policy_str}. "
        + ("Analyst must verify existing controls block the specific exploit vector." if policy_refs else "No formal Risk Acceptance on file."),
        "",
        "## 4. Risk Scoring (5×5 Matrix)",
        f"- **Inherent Risk:** Likelihood `{inh_l}` × Impact `{inh_i}` = **`{inh_l * inh_i}`**",
        f"- **Current Residual Risk:** Likelihood `{res_l}` × Impact `{res_i}` = **`{res_l * res_i}`**",
        "",
        "## 5. Recommended Remediation & Verification",
        "1. Confirm whether the affected component/version is actively reachable and meets exploit preconditions.",
        "2. Check Graylog telemetry for exploitation indicators against impacted host(s).",
        "3. Apply vendor security patch/upgrade or compensating network/WAF isolation if an upgrade is blocked.",
        "4. Confirm the updated package version appears in Grafana Host Inventory after next sync.",
        "",
        "## 6. Human Evaluation Checklist",
        "- [ ] Verified exploit preconditions & network exposure on all impacted host(s)",
        "- [ ] Checked Graylog logs for anomalous activity / IOCs",
        "- [ ] Recorded decision: `Patch` / `Mitigate & RA-*` / `Isolate` / `Non-Exploitable`",
        "- [ ] Updated Living Risk Register and closed DFIR-IRIS case",
        "",
        "## 7. References & Drill-Down Links",
        f"- **Advisory:** {advisory_url or 'n/a'}",
        f"- **Risk Register:** {GRAFANA_URL}/d/living-risk-register",
        f"- **SecOps SLA Tracker:** {GRAFANA_URL}/d/secops-operations",
        host_links,
    ]
    return "\n".join(lines)


async def run_cve_evaluation_and_ticketing(backfill_mode: bool = False) -> Dict[str, Any]:
    """Evaluate all CVEs against fleet inventory/use-cases, create/update DFIR-IRIS tickets,
    attach 3 SLA remediation tasks on new tickets, and dispatch email alerts.
    """
    all_findings_resp = await _mcp_get("/tools/get_all_cve_findings", {"caller": "cyberflight-ticketing"})
    inv_resp = await _mcp_get("/tools/get_host_inventory", {"limit": 2000, "caller": "cyberflight-ticketing"})
    existing_resp = await _mcp_get("/tools/get_cve_tickets", {"limit": 500, "caller": "cyberflight-ticketing"})

    findings = all_findings_resp.get("findings") or []
    existing_map = {t["cve_id"]: t for t in (existing_resp.get("tickets") or [])}

    procs_by_host: Dict[str, List[Dict[str, Any]]] = {}
    for p in (inv_resp.get("processes") or []):
        procs_by_host.setdefault(p["asset_hostname"], []).append(p)

    pkgs_by_host_name: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for pk in (inv_resp.get("packages") or []):
        pkgs_by_host_name[(pk["asset_hostname"], pk["package_name"].lower())] = pk

    # Group findings by cve_id (1 ticket per CVE aggregating all impacted hosts)
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        cid = str(f.get("cve_id") or "").strip()
        if cid:
            grouped.setdefault(cid, []).append(f)

    # Filter to High/Critical/KEV CVEs eligible for SecOps ticketing
    eligible_ids = []
    for cid, grp in grouped.items():
        top_sev = max((g.get("severity") or "Low" for g in grp), key=lambda s: SEV_RANK.get(s, 0))
        any_kev = any(bool(g.get("in_cisa_kev")) for g in grp)
        max_cvss = max((float(g["cvss_score"]) for g in grp if g.get("cvss_score") is not None), default=None)
        if top_sev in ("Critical", "High") or any_kev or (max_cvss is not None and max_cvss >= 7.0):
            eligible_ids.append(cid)

    epss_map = await _fetch_epss_batch(eligible_ids)

    now = datetime.now(timezone.utc)
    created_tickets: List[Dict[str, Any]] = []
    updated_count = 0
    errors: List[str] = []

    for cve_id in sorted(eligible_ids):
        grp = grouped[cve_id]
        raw_sev = max((g.get("severity") or "High" for g in grp), key=lambda s: SEV_RANK.get(s, 0))
        in_kev = any(bool(g.get("in_cisa_kev")) for g in grp)
        cvss_vals = [float(g["cvss_score"]) for g in grp if g.get("cvss_score") is not None]
        cvss = max(cvss_vals) if cvss_vals else None
        if cvss is not None and cvss >= 9.0:
            raw_sev = "Critical"

        canon = _extract_canonical_cve(cve_id)
        epss = epss_map.get(canon) if canon else None

        impacted_details: List[Dict[str, Any]] = []
        policy_refs_set = set()
        any_running = False
        any_listening = False
        any_unaccepted = False
        any_critical_asset = False

        for g in grp:
            host = g["asset_hostname"]
            env = str(g.get("environment") or "infra")
            crit = str(g.get("criticality") or "medium")
            pref = str(g.get("policy_ref") or "").strip()
            posture = str(g.get("risk_posture") or "unaccepted")
            if pref:
                policy_refs_set.add(pref)
            else:
                any_unaccepted = True
            if crit == "critical" or env in ("hypervisor", "control-plane"):
                any_critical_asset = True

            matched_procs = _match_host_processes(host, g.get("component") or "", procs_by_host)
            base_pkg = (g.get("component") or "").lower().split()[0] if g.get("component") else ""
            pkg_row = pkgs_by_host_name.get((host, base_pkg))
            is_running = bool(matched_procs) or bool(pkg_row and pkg_row.get("is_running"))
            listen_ports = ", ".join(sorted({p["listen_ports"] for p in matched_procs if p.get("listen_ports")}))
            if is_running:
                any_running = True
            if listen_ports:
                any_listening = True

            impacted_details.append(
                {
                    "host": host,
                    "env": env,
                    "criticality": crit,
                    "component": g.get("component") or "",
                    "running": is_running,
                    "listen": listen_ports[:120],
                    "policy_ref": pref,
                    "posture": posture,
                }
            )

        policy_refs = sorted(policy_refs_set)
        # Contextual effective severity calculation
        if (
            (in_kev and any_unaccepted and (any_running or any_critical_asset))
            or (cvss is not None and cvss >= 9.0 and any_unaccepted)
            or (raw_sev == "Critical" and any_unaccepted)
        ):
            eff_sev = "Critical"
        elif raw_sev == "Critical" and not any_unaccepted:
            eff_sev = "High"  # Compensated RA-* Critical still requires human control-validation
        elif (in_kev and not any_unaccepted) or (epss and epss[0] >= 0.5 and any_listening and any_unaccepted):
            eff_sev = "Critical" if any_unaccepted else "High"
        else:
            eff_sev = "High" if raw_sev in ("High", "Critical") else raw_sev

        triage_hrs, remediate_hrs = SLA_HOURS.get(eff_sev, (72, 336))
        existing = existing_map.get(cve_id)
        if existing and existing.get("opened_at"):
            opened_dt = datetime.fromisoformat(str(existing["opened_at"]).replace("Z", "+00:00"))
            triage_due = datetime.fromisoformat(str(existing["triage_due_at"]).replace("Z", "+00:00"))
            remediate_due = datetime.fromisoformat(str(existing["remediate_due_at"]).replace("Z", "+00:00"))
            sla_status = existing.get("sla_status") or "on_track"
            iris_state = existing.get("iris_state") or "Open"
        else:
            opened_dt = now
            triage_due = now + timedelta(hours=triage_hrs)
            remediate_due = now + timedelta(hours=remediate_hrs)
            sla_status = "on_track"
            iris_state = "Open"

        hosts_csv = ", ".join(sorted({d["host"] for d in impacted_details}))
        soc_id = f"CVE-EVAL-{cve_id}"[:64]
        eval_summary = (
            f"{cve_id} ({eff_sev}{', KEV' if in_kev else ''}{f', CVSS {cvss}' if cvss is not None else ''}) "
            f"impacts {len(impacted_details)} host(s): {hosts_csv}. "
            f"Running={any_running}, Listening={any_listening}, "
            f"Controls={', '.join(policy_refs) if policy_refs else 'none (unaccepted)'}. "
            f"SLA: triage {triage_hrs}h / remediate {remediate_hrs}h."
        )
        ticket_md = _build_ticket_markdown(
            cve_id=cve_id,
            soc_id=soc_id,
            raw_sev=raw_sev,
            eff_sev=eff_sev,
            cvss=cvss,
            in_kev=in_kev,
            epss=epss,
            triage_due=triage_due,
            remediate_due=remediate_due,
            triage_hrs=triage_hrs,
            remediate_hrs=remediate_hrs,
            findings=grp,
            impacted_details=impacted_details,
            policy_refs=policy_refs,
            eval_summary=eval_summary,
        )

        # Deduplicated DFIR-IRIS case creation
        iris_case_id = str((existing or {}).get("iris_case_id") or "")
        iris_case_url = str((existing or {}).get("iris_case_url") or "")
        is_new_case = False
        tags_list = ["cve", f"sla-{eff_sev.lower()}"]
        if in_kev:
            tags_list.append("kev")
        if any_listening:
            tags_list.append("listening")
        if policy_refs:
            tags_list.append("ra-review")

        if not iris_case_id:
            case_title = (
                f"[{eff_sev.upper()}{' | KEV' if in_kev else ''}{f' | CVSS {cvss}' if cvss is not None else ''}] "
                f"{cve_id} — {grp[0].get('component', '')[:60]}"
            )
            try:
                cres = await _mcp_post(
                    "/tools/create_iris_case",
                    {
                        "title": case_title[:180],
                        "description": ticket_md,
                        "soc_id": soc_id,
                        "severity": eff_sev,
                        "asset_hostname": impacted_details[0]["host"],
                        "policy_ref": ",".join(policy_refs),
                        "rule_id": "CVE-EVAL-TICKETING",
                        "risk_id": "",
                        "alert_key": f"cve-eval:{cve_id}",
                        "classification_id": IRIS_CLASSIFICATION_VULN,
                        "case_tags": ",".join(tags_list),
                        "state_id": IRIS_STATE_OPEN,
                        "raw_description": True,
                        "caller": "cyberflight-ticketing",
                    },
                )
                iris_case_id = str(cres.get("case_id") or "")
                iris_case_url = str(cres.get("case_url") or (f"{IRIS_URL}/case?cid={iris_case_id}" if iris_case_id else ""))
                is_new_case = cres.get("status") == "created"
            except Exception as e:
                errors.append(f"IRIS create failed for {cve_id}: {type(e).__name__}")

        # Attach 3 structured SLA remediation tasks on newly created IRIS cases
        if is_new_case and iris_case_id:
            tasks = [
                (
                    f"[SLA Triage due {triage_due.strftime('%Y-%m-%d')}] Evaluate {cve_id} exposure & preconditions",
                    f"Verify affected package versions, exploit preconditions, and Graylog logs on: {hosts_csv}.",
                    "sla-triage",
                ),
                (
                    f"[SLA Remediate due {remediate_due.strftime('%Y-%m-%d')}] Remediate or mitigate {cve_id}",
                    f"Patch/upgrade impacted package(s) or document/validate compensating controls ({', '.join(policy_refs) or 'new RA-*'}).",
                    "sla-remediate",
                ),
                (
                    f"[Closeout] Verify fix in Host Inventory & close {cve_id}",
                    "Confirm updated package version in Grafana Host Inventory, update Living Risk Register, and set IRIS case state to Closed.",
                    "closeout",
                ),
            ]
            for t_title, t_desc, t_tag in tasks:
                try:
                    await _mcp_post(
                        "/tools/add_iris_task",
                        {
                            "case_id": iris_case_id,
                            "title": t_title,
                            "description": t_desc,
                            "tags": t_tag,
                            "status_id": 1,
                            "caller": "cyberflight-ticketing",
                        },
                    )
                except Exception:
                    pass

        ticket_payload = {
            "cve_id": cve_id,
            "iris_case_id": iris_case_id,
            "iris_case_url": iris_case_url,
            "soc_id": soc_id,
            "raw_severity": raw_sev,
            "effective_severity": eff_sev,
            "cvss_score": cvss,
            "cvss_vector": "",
            "cwe": "",
            "epss_score": epss[0] if epss else None,
            "epss_percentile": epss[1] if epss else None,
            "in_cisa_kev": in_kev,
            "impacted_hosts": hosts_csv,
            "impacted_host_count": len(impacted_details),
            "running_exposure": any_running,
            "listening_exposure": any_listening,
            "policy_refs": ",".join(policy_refs),
            "sla_triage_hours": triage_hrs,
            "sla_remediate_hours": remediate_hrs,
            "opened_at": opened_dt.isoformat(),
            "triage_due_at": triage_due.isoformat(),
            "remediate_due_at": remediate_due.isoformat(),
            "sla_status": sla_status,
            "iris_state": iris_state,
            "evaluation_summary": eval_summary,
            "ticket_markdown": ticket_md,
            "caller": "cyberflight-ticketing",
        }
        try:
            await _mcp_post("/tools/upsert_cve_ticket", ticket_payload)
            if is_new_case:
                created_tickets.append(ticket_payload)
            else:
                updated_count += 1
        except Exception as e:
            errors.append(f"Ticket upsert failed for {cve_id}: {type(e).__name__}")

    # Email alerting: 1 consolidated digest for backfill (>3 tickets), individual emails for new discoveries
    email_results: List[Dict[str, Any]] = []
    if created_tickets:
        if backfill_mode or len(created_tickets) > 3:
            subj, txt, htm = format_backfill_digest_email(created_tickets)
            eres = await send_email(
                subject=subj,
                text_body=txt,
                html_body=htm,
                severity="Critical" if any(t["effective_severity"] == "Critical" for t in created_tickets) else "High",
                category="cve_backfill_digest",
                record_fn=_record_notification,
            )
            email_results.append(eres)
        else:
            for t in created_tickets:
                subj, txt, htm = format_cve_ticket_email(t)
                eres = await send_email(
                    subject=subj,
                    text_body=txt,
                    html_body=htm,
                    severity=t["effective_severity"],
                    category="cve_ticket",
                    related_cve_id=t["cve_id"],
                    iris_case_id=t["iris_case_id"],
                    record_fn=_record_notification,
                )
                email_results.append(eres)

    status = "error" if (not created_tickets and not updated_count and errors) else ("warning" if errors else "ok")
    summary_text = (
        f"Evaluated {len(eligible_ids)} High/Critical/KEV CVEs: "
        f"{len(created_tickets)} new IRIS ticket(s) created, {updated_count} existing updated, "
        f"{len(email_results)} email alert(s) processed."
        + (f" Notes: {'; '.join(errors[:4])}" if errors else "")
    )
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "cve_evaluation_ticketing",
            "cadence": "every 6h",
            "status": status,
            "items_checked": len(eligible_ids),
            "findings_count": len(created_tickets),
            "summary": summary_text,
            "caller": "cyberflight-ticketing",
        },
    )
    return {
        "job": "cve_evaluation_ticketing",
        "status": status,
        "eligible_cves": len(eligible_ids),
        "created": len(created_tickets),
        "updated": updated_count,
        "emails": [{"status": e["status"], "category": e["category"], "recipient": e["recipient"]} for e in email_results],
        "summary": summary_text,
    }


async def run_sla_monitor() -> Dict[str, Any]:
    """Hourly SLA check syncing live DFIR-IRIS case states and alerting on at-risk/breached tickets."""
    tickets_resp = await _mcp_get("/tools/get_cve_tickets", {"limit": 500, "caller": "cyberflight-ticketing"})
    iris_resp = await _mcp_get("/tools/list_iris_cases", {"caller": "cyberflight-ticketing"})
    iris_state_map = {str(c.get("case_id")): str(c.get("state") or "open").title() for c in (iris_resp.get("cases") or [])}

    now = datetime.now(timezone.utc)
    alerts: List[Dict[str, Any]] = []
    breached_cnt = 0
    at_risk_cnt = 0
    closed_cnt = 0

    for t in (tickets_resp.get("tickets") or []):
        cid = str(t.get("iris_case_id") or "")
        iris_st = iris_state_map.get(cid, t.get("iris_state") or "Open")
        triage_due = datetime.fromisoformat(str(t["triage_due_at"]).replace("Z", "+00:00"))
        remediate_due = datetime.fromisoformat(str(t["remediate_due_at"]).replace("Z", "+00:00"))
        opened = datetime.fromisoformat(str(t["opened_at"]).replace("Z", "+00:00"))
        prev_sla = str(t.get("sla_status") or "on_track")

        if iris_st.lower() == "closed":
            new_sla = "closed"
            closed_cnt += 1
        elif now > remediate_due:
            new_sla = "remediate_breached"
            breached_cnt += 1
        elif now > triage_due:
            new_sla = "triage_breached"
            breached_cnt += 1
        else:
            triage_win = max(1.0, (triage_due - opened).total_seconds())
            triage_rem = (triage_due - now).total_seconds()
            if (triage_rem / triage_win) <= 0.25:
                new_sla = "at_risk"
                at_risk_cnt += 1
            else:
                new_sla = "on_track"

        needs_notify = False
        if new_sla in ("at_risk", "triage_breached", "remediate_breached") and new_sla != prev_sla:
            needs_notify = True

        update_payload = {
            **t,
            "iris_state": iris_st,
            "sla_status": new_sla,
            "last_notified_at": now.isoformat() if needs_notify else t.get("last_notified_at"),
            "ticket_markdown": "",
            "caller": "cyberflight-ticketing",
        }
        await _mcp_post("/tools/upsert_cve_ticket", update_payload)
        if needs_notify:
            alerts.append({**t, "sla_status": new_sla})

    email_sent = 0
    if alerts:
        subj, txt, htm = format_sla_alert_email(alerts)
        await send_email(
            subject=subj,
            text_body=txt,
            html_body=htm,
            severity="Critical" if any("breached" in a["sla_status"] for a in alerts) else "High",
            category="sla_alert",
            record_fn=_record_notification,
        )
        email_sent = 1

    status = "warning" if (breached_cnt or at_risk_cnt) else "ok"
    summary_text = (
        f"Checked {len(tickets_resp.get('tickets') or [])} CVE tickets: "
        f"{breached_cnt} breached, {at_risk_cnt} at_risk, {closed_cnt} closed, {email_sent} alert(s) triggered."
    )
    await _mcp_post(
        "/tools/record_job_run",
        {
            "job_name": "sla_compliance_check",
            "cadence": "every 1h",
            "status": status,
            "items_checked": len(tickets_resp.get("tickets") or []),
            "findings_count": breached_cnt + at_risk_cnt,
            "summary": summary_text,
            "caller": "cyberflight-ticketing",
        },
    )
    return {
        "job": "sla_compliance_check",
        "status": status,
        "breached": breached_cnt,
        "at_risk": at_risk_cnt,
        "closed": closed_cnt,
        "summary": summary_text,
    }


async def send_test_email() -> Dict[str, Any]:
    subject = "[CyberFlight SecOps] Test Email Alert — SMTP Verification"
    text_body = "This is a test alert from CyberFlight SecOps confirming email alerting is configured."
    html_body = "<p>This is a <b>test alert</b> from CyberFlight SecOps confirming email alerting is configured.</p>"
    return await send_email(
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        severity="Low",
        category="test_email",
        record_fn=_record_notification,
    )
