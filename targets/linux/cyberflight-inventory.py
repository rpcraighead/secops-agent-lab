#!/usr/bin/env python
"""Lightweight read-only host process & software-version inventory collector.

Compatible with both Python 2.7 (CentOS 7) and Python 3.x (Rocky 9 / Ubuntu 22).
Zero third-party dependencies. Serves a static JSON snapshot read-only with IP allowlisting.
"""
from __future__ import print_function

import argparse
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time

try:
    from SocketServer import ThreadingMixIn
    from BaseHTTPServer import HTTPServer, BaseHTTPRequestHandler
except ImportError:
    from socketserver import ThreadingMixIn
    from http.server import HTTPServer, BaseHTTPRequestHandler

SECRET_ARG_RE = re.compile(
    r"(--?(?:password|passwd|token|secret|api[-_]?key|auth)\s*[= ]\s*)(\S+)",
    re.I,
)
PID_RE = re.compile(r"pid=(\d+)")
PID_SLASH_RE = re.compile(r"\b(\d+)/[^\s,]+")


def run_cmd(args, timeout_ignored=None):
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out, err = proc.communicate()
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return proc.returncode, out, err
    except Exception:
        return 1, "", ""


def read_os_release():
    info = {}
    try:
        with open("/etc/os-release", "r") as f:
            for line in f:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    info[k] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return info


def detect_ecosystem(os_info, has_rpm, has_dpkg):
    oid = (os_info.get("ID") or "").lower()
    id_like = (os_info.get("ID_LIKE") or "").lower()
    ver = (os_info.get("VERSION_ID") or "").strip()
    major = ver.split(".")[0] if ver else ""
    if has_dpkg:
        if (oid == "ubuntu" or (oid in ("pop", "linuxmint", "elementary", "zorin") and "ubuntu" in id_like)) and ver:
            return "Ubuntu:%s" % ver
        if oid == "debian" and major:
            return "Debian:%s" % major
        return "Ubuntu:24.04" if ver.startswith("24.") else "Ubuntu:22.04"
    if has_rpm:
        if oid == "rocky" and major:
            return "Rocky Linux:%s" % major
        if oid == "almalinux" and major:
            return "AlmaLinux:%s" % major
        if oid == "centos" and major:
            return "CentOS:%s" % major
        return "Red Hat"
    return "Linux"


def which_bin(candidates):
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def collect_listening_ports():
    """Return dict mapping int(pid) -> sorted list of proto:port strings."""
    ports_by_pid = {}
    ss_bin = which_bin(["/usr/sbin/ss", "/sbin/ss", "/usr/bin/ss", "/bin/ss"])
    ns_bin = which_bin(["/bin/netstat", "/usr/bin/netstat", "/sbin/netstat", "/usr/sbin/netstat"])
    out = ""
    if ss_bin:
        rc, out, _ = run_cmd([ss_bin, "-tulnp"])
    elif ns_bin:
        rc, out, _ = run_cmd([ns_bin, "-tulnp"])
    if not out:
        return ports_by_pid

    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        proto = parts[0].lower()
        if not (proto.startswith("tcp") or proto.startswith("udp")):
            continue
        proto_short = "tcp" if proto.startswith("tcp") else "udp"
        # In ss -tulnp, local address is column 4; in netstat -tulnp, column 3
        local_addr = ""
        if ss_bin and len(parts) >= 5:
            local_addr = parts[4]
        elif len(parts) >= 4:
            local_addr = parts[3]
        if ":" not in local_addr:
            continue
        port_str = local_addr.rsplit(":", 1)[-1]
        if not port_str.isdigit():
            continue
        label = "%s:%s" % (proto_short, port_str)

        pids = []
        for m in PID_RE.findall(line):
            pids.append(int(m))
        if not pids:
            for m in PID_SLASH_RE.findall(line):
                pids.append(int(m))
        for pid in pids:
            s = ports_by_pid.setdefault(pid, set())
            s.add(label)

    res = {}
    for pid, pset in ports_by_pid.items():
        res[pid] = sorted(pset)
    return res


def redact_cmdline(cmd):
    if not cmd:
        return ""
    cleaned = SECRET_ARG_RE.sub(r"\1[REDACTED]", cmd)
    if len(cleaned) > 300:
        cleaned = cleaned[:300]
    return cleaned


def resolve_pkg_for_exe(exe_path, has_rpm, has_dpkg, cache):
    if not exe_path or exe_path.startswith("/tmp/") or " (deleted)" in exe_path:
        return "", ""
    if exe_path in cache:
        return cache[exe_path]
    pkg_name, pkg_ver = "", ""
    if has_rpm:
        rc, out, _ = run_cmd(["/usr/bin/rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}", exe_path])
        if rc == 0 and "\t" in out and "not owned" not in out:
            first = out.splitlines()[0].strip()
            parts = first.split("\t", 1)
            if len(parts) == 2:
                pkg_name, pkg_ver = parts[0].strip(), parts[1].strip()
    elif has_dpkg:
        rc, out, _ = run_cmd(["/usr/bin/dpkg", "-S", exe_path])
        if rc == 0 and ":" in out:
            cand = out.splitlines()[0].split(":", 1)[0].strip()
            rc2, out2, _ = run_cmd(["/usr/bin/dpkg-query", "-W", "-f=${Package}\t${Version}", cand])
            if rc2 == 0 and "\t" in out2:
                parts = out2.splitlines()[0].split("\t", 1)
                if len(parts) == 2:
                    pkg_name, pkg_ver = parts[0].strip(), parts[1].strip()
    cache[exe_path] = (pkg_name, pkg_ver)
    return pkg_name, pkg_ver


def collect_processes(ports_by_pid, has_rpm, has_dpkg):
    procs = []
    running_pkgs = set()
    exe_cache = {}
    rc, out, _ = run_cmd(["/bin/ps", "-eo", "pid,ppid,user:32,pcpu,pmem,rss,comm,args", "--no-headers"])
    if rc != 0 or not out:
        rc, out, _ = run_cmd(["/usr/bin/ps", "-eo", "pid,ppid,user:32,pcpu,pmem,rss,comm,args", "--no-headers"])
    if rc != 0 or not out:
        return procs, running_pkgs

    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 7)
        if len(parts) < 7:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            cpu_pct = round(float(parts[3]), 1)
            mem_pct = round(float(parts[4]), 1)
            rss_mb = round(float(parts[5]) / 1024.0, 1)
        except ValueError:
            continue
        user = parts[2]
        comm = parts[6]
        args = parts[7] if len(parts) >= 8 else comm
        # Skip kernel threads like [kworker/...]
        if args.startswith("[") and args.endswith("]"):
            continue
        listen_list = ports_by_pid.get(pid, [])
        listen_str = ", ".join(listen_list)

        pkg_name, pkg_ver = "", ""
        if listen_list or comm in ("sshd", "rsyslogd", "nginx", "httpd", "postgres", "mysqld", "java", "php", "node_exporter", "python", "python3", "systemd"):
            try:
                exe_path = os.readlink("/proc/%d/exe" % pid)
                pkg_name, pkg_ver = resolve_pkg_for_exe(exe_path, has_rpm, has_dpkg, exe_cache)
            except Exception:
                pass
        if pkg_name:
            running_pkgs.add(pkg_name.lower())

        procs.append({
            "pid": pid,
            "ppid": ppid,
            "username": user[:64],
            "process_name": comm[:128],
            "cmdline": redact_cmdline(args),
            "cpu_pct": cpu_pct,
            "mem_pct": mem_pct,
            "rss_mb": rss_mb,
            "listen_ports": listen_str[:160],
            "package_name": pkg_name[:128],
            "package_version": pkg_ver[:128],
        })
    return procs, running_pkgs


def collect_packages(ecosystem, has_rpm, has_dpkg, running_pkgs):
    pkgs = {}

    def add_pkg(name, version, arch, eco, is_run=False):
        name = (name or "").strip()
        version = (version or "").strip()
        if not name or not version:
            return
        key = (name, eco)
        prev = pkgs.get(key)
        if prev is not None:
            if is_run:
                prev["is_running"] = True
            return
        pkgs[key] = {
            "package_name": name[:128],
            "version": version[:128],
            "arch": (arch or "")[:32],
            "ecosystem": eco[:40],
            "is_running": bool(is_run or (name.lower() in running_pkgs)),
        }

    if has_rpm:
        rc, out, _ = run_cmd(["/usr/bin/rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"])
        if rc == 0:
            for line in out.splitlines():
                parts = line.strip().split("\t")
                if len(parts) >= 2:
                    arch = parts[2] if len(parts) >= 3 else ""
                    add_pkg(parts[0], parts[1], arch, ecosystem)
    elif has_dpkg:
        rc, out, _ = run_cmd(["/usr/bin/dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n"])
        if rc == 0:
            for line in out.splitlines():
                parts = line.strip().split("\t")
                if len(parts) >= 2:
                    arch = parts[2] if len(parts) >= 3 else ""
                    add_pkg(parts[0], parts[1], arch, ecosystem)

    # Detect key runtimes and lab-simulated legacy apps
    runtime_checks = [
        ("openssl", ["/usr/bin/openssl", "version"], r"OpenSSL\s+([0-9][^\s]+)", "runtime"),
        ("openssh", ["/usr/sbin/sshd", "-V"], r"OpenSSH_([0-9][^\s,]+)", "runtime"),
        ("python3", ["/usr/bin/python3", "--version"], r"Python\s+([0-9][^\s]+)", "runtime"),
        ("python2", ["/usr/bin/python", "--version"], r"Python\s+([0-9][^\s]+)", "runtime"),
        ("java", ["java", "-version"], r'version\s+"([^"]+)"', "runtime"),
        ("php", ["php", "-v"], r"PHP\s+([0-9][^\s-]+)", "runtime"),
    ]
    for name, cmd, pat, eco in runtime_checks:
        if cmd[0].startswith("/") and not os.path.isfile(cmd[0]):
            continue
        rc, out, err = run_cmd(cmd)
        blob = (out or "") + "\n" + (err or "")
        m = re.search(pat, blob)
        if m:
            is_run = name in running_pkgs or any(name in rp for rp in running_pkgs)
            add_pkg(name + "-runtime", m.group(1), platform.machine(), eco, is_run=is_run)

    # Lab-simulated legacy services mapped to authoritative OSV ecosystems
    if os.path.isfile("/opt/legacy-tomcat/server.py"):
        add_pkg("org.apache.tomcat:tomcat-catalina", "8.5.75", "noarch", "Maven", is_run=True)
    if os.path.isfile("/opt/legacy-partner-php/server.py"):
        add_pkg("php", "7.4.33", "noarch", "Debian:11", is_run=True)

    return sorted(pkgs.values(), key=lambda x: (not x["is_running"], x["package_name"].lower()))


def collect_snapshot(out_path):
    os_info = read_os_release()
    has_rpm = os.path.isfile("/usr/bin/rpm")
    has_dpkg = os.path.isfile("/usr/bin/dpkg-query")
    ecosystem = detect_ecosystem(os_info, has_rpm, has_dpkg)
    ports_by_pid = collect_listening_ports()
    processes, running_pkgs = collect_processes(ports_by_pid, has_rpm, has_dpkg)
    packages = collect_packages(ecosystem, has_rpm, has_dpkg, running_pkgs)

    snapshot = {
        "hostname": socket.gethostname().split(".")[0],
        "os_name": os_info.get("PRETTY_NAME") or platform.platform(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "ecosystem": ecosystem,
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "process_count": len(processes),
        "listening_count": sum(1 for p in processes if p["listen_ports"]),
        "package_count": len(packages),
        "processes": processes,
        "packages": packages,
    }

    parent = os.path.dirname(out_path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(snapshot, f)
    os.chmod(tmp_path, 0o644)
    os.rename(tmp_path, out_path)
    print(
        "Collected %s: %d processes (%d listening), %d packages (%s)"
        % (snapshot["hostname"], snapshot["process_count"], snapshot["listening_count"], snapshot["package_count"], ecosystem)
    )


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(snapshot_file, allow_entries):
    class InventoryHandler(BaseHTTPRequestHandler):
        def _allowed(self):
            client_ip = self.client_address[0]
            for entry in allow_entries:
                if entry.endswith("."):
                    if client_ip.startswith(entry):
                        return True
                elif client_ip == entry:
                    return True
            return False

        def _send_json(self, code, payload_bytes):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload_bytes)

        def do_GET(self):
            if not self._allowed():
                self._send_json(403, b'{"error":"forbidden"}')
                return
            if self.path == "/health":
                self._send_json(200, b'{"status":"ok"}')
                return
            if self.path == "/snapshot.json":
                try:
                    with open(snapshot_file, "rb") as f:
                        data = f.read()
                    self._send_json(200, data)
                except Exception:
                    self._send_json(503, b'{"error":"snapshot_unavailable"}')
                return
            self._send_json(404, b'{"error":"not_found"}')

        def log_message(self, fmt, *args):
            return

    return InventoryHandler


def serve_snapshot(snapshot_file, port):
    allow_raw = os.environ.get("INVENTORY_ALLOW_FROM", "127.0.0.1")
    allow_ips = set(x.strip() for x in allow_raw.split(",") if x.strip())
    handler = make_handler(snapshot_file, allow_ips)
    server = ThreadedHTTPServer(("0.0.0.0", port), handler)
    print("Serving inventory snapshot %s on :%d (allow=%s)" % (snapshot_file, port, ",".join(sorted(allow_ips))))
    sys.stdout.flush()
    server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description="CyberFlight host process & software inventory collector")
    parser.add_argument("--collect", action="store_true", help="Collect snapshot JSON")
    parser.add_argument("--serve", action="store_true", help="Serve snapshot JSON read-only over HTTP")
    parser.add_argument("--out", default="/var/lib/cyberflight-inventory/snapshot.json")
    parser.add_argument("--file", default="/var/lib/cyberflight-inventory/snapshot.json")
    parser.add_argument("--port", type=int, default=9101)
    args = parser.parse_args()

    if args.collect:
        collect_snapshot(args.out)
    elif args.serve:
        serve_snapshot(args.file, args.port)
    else:
        parser.error("Specify --collect or --serve")


if __name__ == "__main__":
    main()
