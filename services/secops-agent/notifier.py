"""SMTP email alerting helper for CyberFlight SecOps tickets and SLA notifications.

Gracefully records 'queued_no_smtp_creds' when SMTP credentials are not yet configured in .env,
so workflows never crash while maintaining a full audit log in alert_notifications.
"""
import asyncio
import html
import os
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def get_smtp_config() -> Dict[str, Any]:
    return {
        "to": os.environ.get("ALERT_EMAIL_TO", "").strip(),
        "host": os.environ.get("SMTP_HOST", "").strip(),
        "port": int(os.environ.get("SMTP_PORT", "587") or 587),
        "starttls": _bool_env("SMTP_STARTTLS", True),
        "use_ssl": _bool_env("SMTP_USE_SSL", False),
        "allow_unauth": _bool_env("SMTP_ALLOW_UNAUTH", False),
        "user": os.environ.get("SMTP_USER", "").strip(),
        "password": os.environ.get("SMTP_PASS", "").strip(),
        "sender": os.environ.get("SMTP_FROM", "cyberflight-secops@lab.rpc-cyberflight.com").strip(),
    }


def _send_smtp_sync(cfg: Dict[str, Any], subject: str, text_body: str, html_body: str) -> Tuple[str, str]:
    recipient = cfg["to"]
    if not recipient:
        return "skipped", "ALERT_EMAIL_TO not configured in .env"
    if not cfg["host"]:
        return "queued_no_smtp_creds", "SMTP_HOST not configured in .env"
    if not cfg["user"] and not cfg["allow_unauth"]:
        return "queued_no_smtp_creds", "SMTP credentials not yet configured in .env (SMTP_USER/SMTP_PASS)"

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = cfg["sender"]
    msg["To"] = recipient
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    context = ssl.create_default_context()
    try:
        if cfg["use_ssl"]:
            with smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=12, context=context) as server:
                if cfg["user"]:
                    server.login(cfg["user"], cfg["password"])
                server.sendmail(cfg["sender"], [r.strip() for r in recipient.split(",") if r.strip()], msg.as_string())
        else:
            with smtplib.SMTP(cfg["host"], cfg["port"], timeout=12) as server:
                server.ehlo()
                if cfg["starttls"]:
                    server.starttls(context=context)
                    server.ehlo()
                if cfg["user"]:
                    server.login(cfg["user"], cfg["password"])
                server.sendmail(cfg["sender"], [r.strip() for r in recipient.split(",") if r.strip()], msg.as_string())
        return "sent", f"Delivered via {cfg['host']}:{cfg['port']}"
    except Exception as e:
        return "failed", f"{type(e).__name__}: {str(e)[:300]}"


async def send_email(
    subject: str,
    text_body: str,
    html_body: str,
    severity: str,
    category: str,
    related_cve_id: str = "",
    iris_case_id: str = "",
    record_fn: Optional[Callable[[Dict[str, Any]], Awaitable[Any]]] = None,
) -> Dict[str, Any]:
    cfg = get_smtp_config()
    loop = asyncio.get_running_loop()
    status, detail = await loop.run_in_executor(None, _send_smtp_sync, cfg, subject, text_body, html_body)
    payload = {
        "channel": "email",
        "recipient": cfg["to"] or "unconfigured",
        "severity": severity,
        "category": category,
        "subject": subject[:240],
        "status": status,
        "related_cve_id": related_cve_id[:48],
        "iris_case_id": str(iris_case_id or "")[:32],
        "detail": detail[:480],
    }
    if record_fn is not None:
        try:
            await record_fn(payload)
        except Exception as e:
            print(f"alert_notifications record warning: {e}", flush=True)
    return payload


def _sev_color(sev: str) -> str:
    return {
        "Critical": "#d93025",
        "High": "#e37400",
        "Medium": "#b06000",
        "Low": "#1e8e3e",
    }.get(sev, "#3c4043")


def format_cve_ticket_email(ticket: Dict[str, Any]) -> Tuple[str, str, str]:
    cve = ticket["cve_id"]
    eff = ticket["effective_severity"]
    kev = " | KEV" if ticket.get("in_cisa_kev") else ""
    cvss = f" | CVSS {ticket['cvss_score']}" if ticket.get("cvss_score") is not None else ""
    subject = f"[CyberFlight SecOps] [{eff.upper()}{kev}{cvss}] New Ticket: {cve} (IRIS #{ticket.get('iris_case_id', '')})"
    iris_url = ticket.get("iris_case_url") or ""
    epss_str = f"{float(ticket['epss_score']) * 100:.1f}%" if ticket.get("epss_score") is not None else "n/a"

    text_body = (
        f"CyberFlight SecOps — New High/Critical CVE Ticket\n"
        f"=================================================\n"
        f"CVE ID:             {cve}\n"
        f"IRIS Case:          #{ticket.get('iris_case_id', '')} ({iris_url})\n"
        f"Effective Severity: {eff} (Raw: {ticket.get('raw_severity', eff)})\n"
        f"CVSS / EPSS / KEV:  {ticket.get('cvss_score', 'n/a')} / {epss_str} / {'YES' if ticket.get('in_cisa_kev') else 'No'}\n"
        f"Impacted Hosts:     {ticket.get('impacted_hosts', '')}\n"
        f"SLA Triage Due:     {ticket.get('triage_due_at', '')}\n"
        f"SLA Remediate Due:  {ticket.get('remediate_due_at', '')}\n\n"
        f"Summary:\n{ticket.get('evaluation_summary', '')}\n"
    )
    html_body = (
        f"<div style='font-family:Arial,sans-serif;max-width:680px;color:#1f2937;'>"
        f"<h2 style='margin:0 0 8px;color:{_sev_color(eff)};'>[{html.escape(eff.upper())}{html.escape(kev)}] {html.escape(cve)}</h2>"
        f"<p style='margin:0 0 12px;'>{html.escape(str(ticket.get('evaluation_summary', '')))}</p>"
        f"<table style='border-collapse:collapse;width:100%;font-size:13px;'>"
        f"<tr><td style='padding:6px;border:1px solid #d1d5db;'><b>IRIS Case</b></td><td style='padding:6px;border:1px solid #d1d5db;'><a href='{html.escape(iris_url)}'>#{html.escape(str(ticket.get('iris_case_id', '')))}</a></td></tr>"
        f"<tr><td style='padding:6px;border:1px solid #d1d5db;'><b>CVSS / EPSS / KEV</b></td><td style='padding:6px;border:1px solid #d1d5db;'>{html.escape(str(ticket.get('cvss_score', 'n/a')))} / {html.escape(epss_str)} / {'YES' if ticket.get('in_cisa_kev') else 'No'}</td></tr>"
        f"<tr><td style='padding:6px;border:1px solid #d1d5db;'><b>Impacted Hosts</b></td><td style='padding:6px;border:1px solid #d1d5db;'>{html.escape(str(ticket.get('impacted_hosts', '')))}</td></tr>"
        f"<tr><td style='padding:6px;border:1px solid #d1d5db;'><b>SLA Triage Due</b></td><td style='padding:6px;border:1px solid #d1d5db;'>{html.escape(str(ticket.get('triage_due_at', '')))}</td></tr>"
        f"<tr><td style='padding:6px;border:1px solid #d1d5db;'><b>SLA Remediate Due</b></td><td style='padding:6px;border:1px solid #d1d5db;'>{html.escape(str(ticket.get('remediate_due_at', '')))}</td></tr>"
        f"</table></div>"
    )
    return subject, text_body, html_body


def format_backfill_digest_email(tickets: List[Dict[str, Any]]) -> Tuple[str, str, str]:
    crit_cnt = sum(1 for t in tickets if t.get("effective_severity") == "Critical")
    high_cnt = sum(1 for t in tickets if t.get("effective_severity") == "High")
    kev_cnt = sum(1 for t in tickets if t.get("in_cisa_kev"))
    subject = f"[CyberFlight SecOps] Initial Backfill Digest: {len(tickets)} CVE Tickets Created ({crit_cnt} Critical, {high_cnt} High)"

    text_lines = [
        f"CyberFlight SecOps — Initial CVE Ticket Backfill Digest",
        f"Total created: {len(tickets)} ({crit_cnt} Critical, {high_cnt} High, {kev_cnt} CISA KEV)",
        f"SLAs: Critical = 24h/72h | High = 3d/14d | Medium = 7d/30d | Low = 14d/90d",
        "",
    ]
    rows_html = []
    for t in tickets:
        kev = "KEV" if t.get("in_cisa_kev") else "no"
        cvss = str(t.get("cvss_score")) if t.get("cvss_score") is not None else "n/a"
        cid = str(t.get("iris_case_id", ""))
        url = str(t.get("iris_case_url", ""))
        text_lines.append(
            f"- [{t['effective_severity']}] {t['cve_id']} (IRIS #{cid}, CVSS={cvss}, KEV={kev}) "
            f"hosts={t.get('impacted_hosts', '')} triage_due={t.get('triage_due_at', '')}"
        )
        rows_html.append(
            "<tr>"
            f"<td style='padding:5px;border:1px solid #d1d5db;color:{_sev_color(t['effective_severity'])};font-weight:bold;'>{html.escape(t['effective_severity'])}</td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'><code>{html.escape(t['cve_id'])}</code></td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'><a href='{html.escape(url)}'>#{html.escape(cid)}</a></td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'>{html.escape(cvss)}</td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'>{kev}</td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'>{html.escape(str(t.get('impacted_hosts', '')))}</td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'>{html.escape(str(t.get('triage_due_at', ''))[:16])}</td>"
            "</tr>"
        )

    html_body = (
        "<div style='font-family:Arial,sans-serif;color:#1f2937;'>"
        f"<h2>CyberFlight SecOps — Initial CVE Ticket Backfill ({len(tickets)} Tickets)</h2>"
        f"<p><b>{crit_cnt} Critical</b> · <b>{high_cnt} High</b> · <b>{kev_cnt} CISA KEV</b><br/>"
        "Standard SecOps SLAs: Critical 24h triage / 72h remediate · High 3d / 14d · Medium 7d / 30d · Low 14d / 90d.</p>"
        "<table style='border-collapse:collapse;font-size:12px;width:100%;'>"
        "<tr style='background:#f3f4f6;'>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>Severity</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>CVE</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>IRIS</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>CVSS</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>KEV</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>Impacted Hosts</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>Triage Due (UTC)</th>"
        "</tr>"
        + "".join(rows_html)
        + "</table></div>"
    )
    return subject, "\n".join(text_lines), html_body


def format_sla_alert_email(tickets: List[Dict[str, Any]]) -> Tuple[str, str, str]:
    breached = [t for t in tickets if "breached" in str(t.get("sla_status", ""))]
    subject = f"[CyberFlight SecOps] SLA Alert: {len(breached)} Breached / {len(tickets) - len(breached)} At Risk"
    text_lines = ["CyberFlight SecOps — SLA Compliance Alert", ""]
    rows_html = []
    for t in tickets:
        st = str(t.get("sla_status", ""))
        cid = str(t.get("iris_case_id", ""))
        url = str(t.get("iris_case_url", ""))
        text_lines.append(
            f"- [{st.upper()}] [{t.get('effective_severity')}] {t['cve_id']} (IRIS #{cid}) "
            f"triage_due={t.get('triage_due_at')} remediate_due={t.get('remediate_due_at')}"
        )
        rows_html.append(
            "<tr>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'><b>{html.escape(st)}</b></td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'>{html.escape(str(t.get('effective_severity', '')))}</td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'><code>{html.escape(t['cve_id'])}</code></td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'><a href='{html.escape(url)}'>#{html.escape(cid)}</a></td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'>{html.escape(str(t.get('triage_due_at', ''))[:16])}</td>"
            f"<td style='padding:5px;border:1px solid #d1d5db;'>{html.escape(str(t.get('remediate_due_at', ''))[:16])}</td>"
            "</tr>"
        )
    html_body = (
        "<div style='font-family:Arial,sans-serif;color:#1f2937;'>"
        f"<h2 style='color:#d93025;'>CyberFlight SLA Alert ({len(tickets)} Tickets)</h2>"
        "<table style='border-collapse:collapse;font-size:12px;width:100%;'>"
        "<tr style='background:#f3f4f6;'>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>SLA Status</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>Severity</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>CVE</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>IRIS</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>Triage Due</th>"
        "<th style='padding:6px;border:1px solid #d1d5db;'>Remediate Due</th>"
        "</tr>"
        + "".join(rows_html)
        + "</table></div>"
    )
    return subject, "\n".join(text_lines), html_body
