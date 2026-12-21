"""Strictly non-destructive, lab-target-scoped vulnerability scanner.

Combines curated read-only Nuclei templates with deterministic Python HTTP/SSH/port probes.
Enforces a hard RFC 1918 + configured lab target allowlist before opening any socket.
"""
import asyncio
import ipaddress
import json
import os
import shutil
import socket
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import httpx

TEMPLATES_DIR = Path(__file__).parent / "nuclei-templates"
EXPECTED_PORTS_BY_HOST: Dict[str, Set[int]] = {
    "lab-legacy-centos7": {22, 9100, 9101},
    "lab-app-rocky9": {22, 8088, 9100, 9101},
    "lab-db-ubuntu22": {22, 8089, 9100, 9101},
    "lab-legacy-win10": {22, 3389, 9101, 9182},
}
DRIFT_PROBE_PORTS = [22, 80, 443, 3389, 8088, 8089, 9100, 9182]


def _is_allowed_lab_ip(ip: str, allowlist: Set[str]) -> bool:
    if not ip or ip not in allowlist:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private and not addr.is_loopback and not addr.is_multicast
    except ValueError:
        return False


def _probe_tcp_open(ip: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False


def _probe_ssh_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(256).decode("utf-8", errors="replace").strip()
            return data.splitlines()[0][:120] if data else ""
    except Exception:
        return ""


async def _probe_http_get(ip: str, port: int) -> Dict[str, Any]:
    url = f"http://{ip}:{port}/"
    try:
        async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
            r = await client.get(url)
            headers = {k.lower(): v for k, v in r.headers.items()}
            return {
                "url": url,
                "status_code": r.status_code,
                "headers": headers,
                "body_snippet": (r.text or "")[:600],
            }
    except Exception:
        return {}


async def _run_nuclei_on_target(target: str, is_tcp: bool = False) -> List[Dict[str, Any]]:
    nuclei_bin = shutil.which("nuclei")
    if not nuclei_bin or not TEMPLATES_DIR.exists():
        return []
    tmpl_arg = str(TEMPLATES_DIR / ("ssh-legacy-openssh.yaml" if is_tcp else ""))
    if not is_tcp:
        tmpl_arg = str(TEMPLATES_DIR)
    cmd = [
        nuclei_bin,
        "-silent",
        "-nc",
        "-jsonl",
        "-no-interactsh",
        "-disable-update-check",
        "-rl",
        "10",
        "-c",
        "2",
        "-timeout",
        "4",
        "-retries",
        "0",
        "-t",
        tmpl_arg,
        "-u",
        target,
    ]
    env = {
        **os.environ,
        "GOMAXPROCS": "1",
        "HOME": "/tmp",
        "XDG_CONFIG_HOME": "/tmp/.config",
        "XDG_CACHE_HOME": "/tmp/.cache",
    }
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=25)
    except Exception:
        return []

    parsed: List[Dict[str, Any]] = []
    for line in stdout.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and obj.get("template-id"):
                parsed.append(obj)
        except Exception:
            continue
    return parsed


def _map_nuclei_severity(raw: str) -> str:
    s = (raw or "").strip().lower()
    return {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
    }.get(s, "Info")


async def scan_lab_targets(asset_profiles: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Run strictly scoped read-only Nuclei + Python probes across configured lab targets."""
    allowlist: Set[str] = set()
    for a in asset_profiles:
        ip = os.environ.get(a["ip_env"], "").strip()
        if ip:
            allowlist.add(ip)

    loop = asyncio.get_running_loop()
    nuclei_available = bool(shutil.which("nuclei"))
    dedup: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    hosts_scanned = 0
    ports_checked = 0
    notes: List[str] = []

    def add_finding(
        hostname: str,
        scanner: str,
        template_id: str,
        endpoint: str,
        severity: str,
        title: str,
        policy_ref: str,
        posture: str,
        evidence: str,
        remediation: str,
    ) -> None:
        key = (hostname, template_id, endpoint)
        if key not in dedup:
            dedup[key] = {
                "asset_hostname": hostname,
                "scanner": scanner,
                "template_id": template_id,
                "target_endpoint": endpoint,
                "severity": severity,
                "title": title,
                "policy_ref": policy_ref,
                "risk_posture": posture,
                "evidence": evidence[:850],
                "remediation": remediation[:480],
            }

    for asset in asset_profiles:
        host = asset["hostname"]
        ip = os.environ.get(asset["ip_env"], "").strip()
        policy_ref = asset.get("policy_ref", "")
        base_posture = "accepted_compensated" if policy_ref else "unaccepted"
        if not _is_allowed_lab_ip(ip, allowlist):
            notes.append(f"{host}: skipped (IP unset or not in private lab allowlist)")
            continue
        hosts_scanned += 1
        expected_ports = EXPECTED_PORTS_BY_HOST.get(host, {p for p, _ in asset["ports"]})
        open_ports: Set[int] = set()

        for port in DRIFT_PROBE_PORTS:
            ports_checked += 1
            is_open = await loop.run_in_executor(None, _probe_tcp_open, ip, port)
            if is_open:
                open_ports.add(port)
                if port not in expected_ports:
                    add_finding(
                        host,
                        "safe-probe",
                        "unexpected-open-port",
                        f"{ip}:{port}/tcp",
                        "Medium",
                        f"Unexpected open TCP port {port} on {host}",
                        policy_ref,
                        base_posture,
                        f"TCP port {port} accepted connections but is not in expected baseline {sorted(expected_ports)}.",
                        f"Confirm business justification for port {port} or restrict via host firewall.",
                    )

        # Skip deep probes when host has no reachable ports (e.g. powered off VM)
        if not open_ports:
            notes.append(f"{host}: offline/no open probe ports")
            continue

        # SSH banner & Nuclei TCP check
        if 22 in open_ports:
            ssh_banner = await loop.run_in_executor(None, _probe_ssh_banner, ip, 22)
            if ssh_banner and any(tok in ssh_banner.lower() for tok in ("openssh_7.", "openssh_6.", "openssh_5.")):
                add_finding(
                    host,
                    "nuclei+safe-probe" if nuclei_available else "safe-probe",
                    "ssh-legacy-openssh",
                    f"{ip}:22/tcp",
                    "High",
                    f"Legacy EOL OpenSSH daemon exposed on {host}",
                    policy_ref,
                    base_posture,
                    f"Observed SSH banner: {ssh_banner}",
                    "Upgrade OS/OpenSSH to a supported release and enforce key-only auth + source ACLs.",
                )
            if nuclei_available:
                for nres in await _run_nuclei_on_target(f"{ip}:22", is_tcp=True):
                    info = nres.get("info") or {}
                    tid = nres.get("template-id", "nuclei-tcp")
                    extracted = ", ".join(str(x) for x in (nres.get("extracted-results") or []))
                    add_finding(
                        host,
                        "nuclei",
                        tid,
                        f"{ip}:22/tcp",
                        _map_nuclei_severity(info.get("severity", "info")),
                        info.get("name") or tid,
                        policy_ref,
                        "informational" if _map_nuclei_severity(info.get("severity", "info")) == "Info" else base_posture,
                        f"Matched {nres.get('matched-at', f'{ip}:22')} {extracted}".strip(),
                        info.get("description") or "Review and remediate legacy network service.",
                    )

        # HTTP GET probes & Nuclei HTTP checks on open web/exporter ports
        for port, kind in asset["ports"]:
            if kind != "http" or port not in open_ports:
                continue
            target_url = f"http://{ip}:{port}"
            resp = await _probe_http_get(ip, port)
            if resp:
                hdrs = resp["headers"]
                srv = hdrs.get("server", "")
                xpb = hdrs.get("x-powered-by", "")
                banner_str = " | ".join(x for x in [f"Server: {srv}" if srv else "", f"X-Powered-By: {xpb}" if xpb else ""] if x)
                body_low = resp["body_snippet"].lower()

                # Missing baseline security headers (skip Prometheus exporter ports)
                if port not in {9100, 9182}:
                    missing = [
                        h
                        for h in ("x-content-type-options", "x-frame-options", "content-security-policy")
                        if h not in hdrs
                    ]
                    if missing:
                        add_finding(
                            host,
                            "safe-probe",
                            "http-missing-security-headers",
                            target_url,
                            "Info",
                            f"Missing HTTP security headers on {host}:{port}",
                            policy_ref,
                            "informational",
                            f"HTTP {resp['status_code']} missing headers: {', '.join(missing)}.",
                            "Set X-Content-Type-Options: nosniff, X-Frame-Options, and Content-Security-Policy at reverse proxy.",
                        )

                # Legacy or verbose runtime banner / body detection
                if any(
                    tok in (banner_str.lower() + " " + body_low)
                    for tok in ("apache-coyote", "tomcat", "php/7.", "basehttp", "python/3.9", "python/3.10")
                ):
                    add_finding(
                        host,
                        "nuclei+safe-probe" if nuclei_available else "safe-probe",
                        "http-legacy-server-banner",
                        target_url,
                        "Medium",
                        f"Legacy or verbose HTTP service banner on {host}:{port}",
                        policy_ref,
                        base_posture,
                        f"HTTP {resp['status_code']} banner: {banner_str or 'legacy body marker detected'}",
                        "Suppress verbose Server headers behind a reverse proxy and maintain documented compensating controls.",
                    )

            # Nuclei HTTP templates (includes prometheus-exporter-unauth on :9100/:9182)
            if nuclei_available:
                for nres in await _run_nuclei_on_target(target_url, is_tcp=False):
                    info = nres.get("info") or {}
                    tid = nres.get("template-id", "nuclei-http")
                    sev = _map_nuclei_severity(info.get("severity", "info"))
                    matcher = nres.get("matcher-name") or ""
                    extracted = ", ".join(str(x) for x in (nres.get("extracted-results") or []))
                    add_finding(
                        host,
                        "nuclei",
                        tid,
                        nres.get("matched-at") or target_url,
                        sev,
                        info.get("name") or tid,
                        policy_ref,
                        "informational" if sev == "Info" else base_posture,
                        f"matcher={matcher} {extracted}".strip() or f"Nuclei template {tid} matched {target_url}",
                        info.get("description") or "Review finding and apply appropriate hardening or compensating controls.",
                    )

    return {
        "scanner": "nuclei+safe-probe" if nuclei_available else "safe-probe",
        "nuclei_available": nuclei_available,
        "hosts_scanned": hosts_scanned,
        "ports_checked": ports_checked,
        "findings": list(dedup.values()),
        "notes": notes,
    }
