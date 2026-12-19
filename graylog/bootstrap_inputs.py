#!/usr/bin/env python3
"""Idempotently bootstrap Graylog Syslog, Beats, and GELF inputs."""
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

GRAYLOG_URL = os.environ.get("GRAYLOG_URL", "http://127.0.0.1:9000").rstrip("/")
USER = os.environ.get("GRAYLOG_ROOT_USERNAME", "admin")
PASSWORD = os.environ.get("GRAYLOG_ROOT_PASSWORD", "")

if not PASSWORD and os.path.exists(".env"):
    for line in open(".env"):
        if line.startswith("GRAYLOG_ROOT_PASSWORD="):
            PASSWORD = line.strip().split("=", 1)[1].strip('"').strip("'")
        elif line.startswith("GRAYLOG_ROOT_USERNAME="):
            USER = line.strip().split("=", 1)[1].strip('"').strip("'")

if not PASSWORD:
    print("ERROR: GRAYLOG_ROOT_PASSWORD not set", file=sys.stderr)
    sys.exit(1)

AUTH = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
HEADERS = {
    "Authorization": f"Basic {AUTH}",
    "Content-Type": "application/json",
    "Accept": "application/json",
    "X-Requested-By": "secops-bootstrap",
}


def req(method: str, path: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(f"{GRAYLOG_URL}{path}", data=data, headers=HEADERS, method=method)
    with urllib.request.urlopen(r, timeout=15) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}


def wait_for_graylog():
    for i in range(60):
        try:
            st = req("GET", "/api/system")
            if st.get("lifecycle") == "running":
                return True
        except Exception:
            pass
        time.sleep(3)
    return False


DESIRED_INPUTS = [
    {
        "title": "Lab Syslog UDP (5140)",
        "type": "org.graylog2.inputs.syslog.udp.SyslogUDPInput",
        "global": True,
        "configuration": {
            "bind_address": "0.0.0.0",
            "port": 5140,
            "recv_buffer_size": 262144,
            "allow_override_date": True,
            "expand_structured_data": False,
            "force_rdns": False,
            "store_full_message": True,
        },
    },
    {
        "title": "Lab Syslog TCP (5140)",
        "type": "org.graylog2.inputs.syslog.tcp.SyslogTCPInput",
        "global": True,
        "configuration": {
            "bind_address": "0.0.0.0",
            "port": 5140,
            "recv_buffer_size": 1048576,
            "allow_override_date": True,
            "expand_structured_data": False,
            "force_rdns": False,
            "store_full_message": True,
            "use_null_delimiter": False,
        },
    },
    {
        "title": "Lab GELF UDP (12201)",
        "type": "org.graylog2.inputs.gelf.udp.GELFUDPInput",
        "global": True,
        "configuration": {
            "bind_address": "0.0.0.0",
            "port": 12201,
            "recv_buffer_size": 262144,
            "decompress_size_limit": 8388608,
        },
    },
    {
        "title": "Lab GELF TCP (12201)",
        "type": "org.graylog2.inputs.gelf.tcp.GELFTCPInput",
        "global": True,
        "configuration": {
            "bind_address": "0.0.0.0",
            "port": 12201,
            "recv_buffer_size": 1048576,
            "use_null_delimiter": True,
            "max_message_size": 2097152,
        },
    },
    {
        "title": "Lab Beats (5044)",
        "type": "org.graylog.plugins.beats.Beats2Input",
        "global": True,
        "configuration": {
            "bind_address": "0.0.0.0",
            "port": 5044,
            "recv_buffer_size": 1048576,
            "no_beats_prefix": False,
        },
    },
]


def main():
    if not wait_for_graylog():
        print("ERROR: Graylog did not reach running state", file=sys.stderr)
        sys.exit(1)
    existing = {inp["title"] for inp in req("GET", "/api/system/inputs").get("inputs", [])}
    for inp in DESIRED_INPUTS:
        if inp["title"] in existing:
            print(f"SKIP (exists): {inp['title']}")
            continue
        try:
            res = req("POST", "/api/system/inputs", inp)
            print(f"CREATED: {inp['title']} -> id={res.get('id')}")
        except urllib.error.HTTPError as e:
            print(f"WARN creating {inp['title']}: {e.code} {e.read().decode()}", file=sys.stderr)


if __name__ == "__main__":
    main()
