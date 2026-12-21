# CyberFlight SecOps & SysOps Lab — Hardening & SSO Rollout Log

> **Security note:** This log records timestamps, configuration changes, backups, verification results, and rollback commands. No raw passwords, API keys, tokens, private keys, or full `.env` dumps are ever recorded here.

- **Source audit baseline:** `cb40278`
- **Control plane host:** `192.168.8.210` (`secops-core`, `/opt/secops-agent-lab`)
- **Primary NIC:** `eth0` (`192.168.8.210/24`, default gateway `192.168.8.1`)
- **DFIR-IRIS Compose:** `/opt/secops-agent-lab/iris-web` (`v2.4.29`)
- **Target fleet:** `192.168.8.211` (`lab-legacy-centos7`), `192.168.8.212` (`lab-app-rocky9`), `192.168.8.213` (`lab-db-ubuntu22`), `192.168.8.214` (`lab-legacy-win10`)
- **Target SSO Domain:** `*.lab.rpc-cyberflight.com` (delegated to GCP Cloud DNS, WireGuard + LAN resolution to `192.168.8.210`)

---

## Stage 0 — Baseline Backups & Change Log Initialization

- **Timestamp:** `2026-12-19T22:15Z`
- **Backup directory on `192.168.8.210`:** `/opt/secops-agent-lab/.backups/pre-hardening` (`mode 0700`)
- **Backed-up files:**
  - `docker-compose.yml`
  - `caddy/Caddyfile`
  - `.env` (`mode 0600`)
  - `iris-web/.env` (`mode 0600`)
  - `grafana/provisioning/datasources/datasources.yml`
  - `grafana/provisioning/dashboards/command-center.json`
  - `prometheus/prometheus.yml`
- **Pre-hardening drift & image notes:**
  - `cyberflight-ragd` running image `0d65b00ef482` vs tagged `:latest` `84cee09a34bd` (recreate required).
  - `secops-pve-exporter` using floating tag `prompve/prometheus-pve-exporter:latest` → digest `sha256:e49466559449074596e762dd09c9a76c9be9b6a1ffacf7bc8ceb827169cb180e`.
  - Host resources: 4 vCPU, 9.7 GiB RAM (4.2 GiB available), 2.0 GiB swap, 54G disk free.
- **Verification:** Backup directory verified `drwx------`, all 7 files present with secret files `0600`.

---

## Stage 1 — Immediate Containment & Image Drift Fix

- **Timestamp:** `2026-12-19T22:16Z`
- **Files modified:**
  - `docker-compose.yml` (loopback bindings `127.0.0.1:{8100,8200,8300,9090}`; pinned `pve-exporter` to `@sha256:e49466559449074596e762dd09c9a76c9be9b6a1ffacf7bc8ceb827169cb180e`; passed `CADDY_CONSOLE_USER`/`CADDY_CONSOLE_PASS_HASH` to `caddy`)
  - `caddy/Caddyfile` (removed `on_demand` TLS, explicit `https://192.168.8.210:8444 { tls internal }`, wrapped in `route {}` so `@blocked` returns `403` before `handle_path`/`handle`, added `basic_auth` on Voice Console proxy)
  - `/opt/secops-agent-lab/.env` (appended generated `CADDY_CONSOLE_USER=admin`, `CADDY_CONSOLE_PASSWORD`, `CADDY_CONSOLE_PASS_HASH` with `$` escaped as `$$`; mode `0600`)
- **Containers recreated:** `secops-ragd` (fixed `0d65b00ef482` → `secops-agent-lab-secops-ragd:latest` drift), `secops-mcp`, `secops-agent`, `secops-prometheus`, `secops-pve-exporter`, `secops-caddy`.
- **Verification (passed):**
  - `ss -tulpn`: `8100`, `8200`, `8300`, `9090` bound exclusively to `127.0.0.1`; only `8444` (plus existing `3000/8443/9000/5044/5140/12201`) on `0.0.0.0`.
  - Loopback health: `:8100/health` `200`, `:8200/health` `200` (`bge-m3-hybrid`, 18 chunks), `:8300/health` `200`, `:9090/-/ready` `200`.
  - External from MacBook: `:8100/:8200/:8300/:9090` all refused (`curl (7)`).
  - External Caddy `:8444`: `/api/reset-seen`, `/api/triage/run`, `/api/workflows/cve-sweep`, `/docs`, `/openapi.json`, `/hermes/api/status` → **`403`**; `/` → **`401`**; authed `/health` → **`200`**; `/hermes/` → **`302 /hermes/login`**.
  - Caddy logs: zero `on-demand TLS` abuse warning.
- **Note on fix during verification:** Initial Caddy config returned `401`/`200` on blocked paths because top-level `respond` ranks below `handle_path`/`handle` in Caddy v2; wrapping directives in `route {}` fixed ordering immediately.
- **Rollback:**
  ```bash
  cp -a /opt/secops-agent-lab/.backups/pre-hardening/{docker-compose.yml,Caddyfile} /opt/secops-agent-lab/
  mv /opt/secops-agent-lab/Caddyfile /opt/secops-agent-lab/caddy/Caddyfile
  cd /opt/secops-agent-lab && docker compose up -d secops-ragd secops-mcp secops-agent prometheus pve-exporter caddy
  ```

---

## Stage 2 — Host/Docker Firewall Isolation, Least-Privilege Identities & Container Hardening

- **Timestamp:** `2026-12-19T22:22Z`
- **2a. Host & `DOCKER-USER` Firewall:**
  - Installed `/usr/local/sbin/secops-docker-firewall.sh` (`0750`) and enabled `secops-docker-firewall.service` (`enabled`/`active`) mirroring [scripts/secops-docker-firewall.sh](file:///Users/ron/.gemini/antigravity/scratch/secops-agent-lab/scripts/secops-docker-firewall.sh).
  - `DOCKER-USER`: allows `ESTABLISHED,RELATED`, then for targets `192.168.8.211`–`214` on `eth0` accepts **only** `5044/tcp`, `5140/tcp+udp`, `12201/tcp+udp` and `DROP`s all other traffic to Docker containers.
  - `ufw`: enabled (`default deny incoming`, explicit `DENY` from targets `211`–`214` to `22,80,443,3000,8443,8444,9000/tcp`, explicit ingest allows for targets, WireGuard/LAN access preserved on `22,80,443,3000,8443,8444,9000/tcp`).
- **2b. Least-Privilege Identities (all secrets stored in `.env` mode `0600`):**
  - **PostgreSQL (`postgres/04_least_privilege.sql`):** Created `grafana_ro` (`NOSUPERUSER`, `SELECT`-only; verified `INSERT` denied) and `mcp_writer` (`NOSUPERUSER`, `SELECT/INSERT/UPDATE` on operational tables, **`SELECT/INSERT`-only on `agent_audit_log`**; verified `UPDATE`/`DELETE` denied). Updated `grafana/provisioning/datasources/datasources.yml` to use `RISK_DB_RO_USER`.
  - **Graylog:** Created role `CyberFlight-LogReader` (read-only search + 3 explicit stream IDs) and user `cyberflight_reader` (`HTTP 200` on search, `HTTP 403` on `/api/users/admin` and `POST /api/roles`).
  - **DFIR-IRIS:** Created `cyberflight-mcp-svc` (`id=2`, `is_service_account=t`, `Analysts` group `1133`, client `1` access) and rotated `IRIS_API_KEY` (`HTTP 200` on `/manage/cases/list`, `HTTP 403` on `/manage/users/list`).
  - **Proxmox (`192.168.8.200`):** Recreated `metrics@pve!grafana` with `--privsep 1`, 1-year expiry (`1829254663`), and explicit `PVEAuditor` ACL; rotated `PVE_TOKEN_VALUE`. Prometheus `proxmox-ve` target verified `up`.
  - **Grafana:** Enabled HTML sanitization (`GF_PANELS_DISABLE_SANITIZE_HTML=false`). Verified live `/api/health` `200`.
- **2c. Container Hardening & Network Segmentation:**
  - Non-root `USER 1001:1001` (`cyberflight`) added to `secops-mcp`, `secops-ragd`, and `secops-agent` Dockerfiles.
  - `cap_drop: [ALL]` + `security_opt: [no-new-privileges:true]` + `mem_limit`/`cpus`/`pids_limit` applied across all 14 core Compose services (minimal `cap_add` only for `mongodb`/`postgres-risk` init caps, `opensearch` `IPC_LOCK`, `graylog` `NET_BIND_SERVICE`, `caddy` `NET_BIND_SERVICE`).
  - Segmented Docker networks: `frontend`, `siem_internal` (`internal: true`), `data_internal` (`internal: true`), `egress`.
  - **Note:** Graylog 6.1 exited `126` on first start because `/opt/java/openjdk/bin/java` carries file cap `cap_net_bind_service=ep`; adding `cap_add: [NET_BIND_SERVICE]` resolved startup cleanly with all 5 inputs `RUNNING`.
- **Verification (passed):**
  - Custom container UIDs: `cyberflight-{mcp,ragd,agent,hermes}` all `uid=1001(cyberflight)`.
  - Isolation: `cyberflight-hermes` and `cyberflight-agent` **BLOCKED** from `secops-opensearch:9200`, `secops-postgres-risk:5432`, and `secops-qdrant:6333`; `cyberflight-mcp` reaches `secops-postgres-risk:5432`.
  - Prometheus: `secops-core`, `proxmox-ve`, `centos7`, `rocky9`, `ubuntu22` all `up` (`win10` remains powered off).
- **Rollback:**
  ```bash
  sudo ufw disable && sudo systemctl disable --now secops-docker-firewall.service && sudo iptables -F DOCKER-USER
  cp -a /opt/secops-agent-lab/.backups/pre-hardening/{docker-compose.yml,datasources.yml,prometheus.yml,command-center.json} /opt/secops-agent-lab/
  ```
  (Restore `.env` from `.backups/pre-hardening/.env` only if reverting DB/Graylog/IRIS/PVE credentials.)

---

## Stage 3 — Application, Guardrail & Reliability Fixes

- **Timestamp:** `2026-12-19T22:22Z`
- **Changes applied:**
  - `services/secops-mcp/app.py`: disabled Swagger/OpenAPI; added constant-time `MCP_API_TOKEN` bearer auth middleware (exempt `/health`); added `validate_safe_url()` allowlist for `iris_case_url`/`advisory_url`; moved Postgres dedup check **before** `iris.create_case()`; suppressed 0-hit background `cyberflight-triage` polls from `agent_audit_log`; switched to `GRAYLOG_MCP_USERNAME`/`GRAYLOG_MCP_PASSWORD`.
  - `services/secops-ragd/app.py`: disabled Swagger so `GET /docs` returns JSON policy index (+ `/policies` alias); protected `POST /reindex` with `RAGD_API_TOKEN`; added explicit `keyword-fallback` (`degraded: true`) on mid-run embedding outage instead of zero vectors.
  - `services/secops-agent/agent.py`, `workflows.py`: disabled Swagger; attached `MCP_API_TOKEN` bearer header to MCP calls; tightened CISA KEV matching to exact `vendorProject`+`product` tuples (no `shortDescription` substring matching).
  - `services/secops-agent/static/index.html`: replaced all `.innerHTML` rendering with `createElement`/`textContent` (`0` `.innerHTML` occurrences).
  - `services/cyberflight-hermes/entrypoint.sh`, `skill/SKILL.md`: injected `MCP_API_TOKEN` into Hermes `.env` (`0600`) and updated MCP header docs.
  - `prometheus/prometheus.yml`: added `scrape_timeout: 15s` to `proxmox-ve`.
  - `grafana/provisioning/dashboards/command-center.json`: removed raw `:8100/:8200/:9090` header links; added `iris_case_url` and `graylog_query_url` links to Panel 30.
  - Graylog retention: capped all 3 index sets (`graylog`, `gl-events`, `gl-system-events`) to `max_number_of_indices=4`, `P7D..P10D` (`HTTP 200`; default `graylog` required `"writable": true`).
  - `cve_findings`: deleted 7 pre-fix false-positive/stale rows (`Drupal Core`, `ADOdb`, `Liferay`, `Grafana`, `PHPMailer`, Ubuntu `Linux Kernel` match); 16 accurate rows remain.
- **Verification (passed):**
  - `MCP`: `/tools/get_risk_register` `401` (no token) / `200` (valid token); `/docs` `404` (authed); `query_graylog` via `cyberflight_reader` `200`.
  - `RAGD`: `/docs` `200` JSON (`has_files_key=True`); `/policies` `200`; `POST /reindex` `401` (no token).
  - `Agent`: `/docs` `404`; audit log churn across triage run `6 -> 7`: `1380 -> 1380` (**delta `0`**).
  - `validate_safe_url`: `javascript:alert(1)` & `https://evil.example/x` → `400`; `nvd.nist.gov` & `iris.lab.rpc-cyberflight.com` → `ALLOW`.
  - `index.html`: `innerHTML` count = `0`.
- **Rollback:** Revert repo commit / restore modified service files from `cb40278` and run `docker compose build secops-mcp secops-ragd secops-agent cyberflight-hermes && docker compose up -d`.

---

## Stage 4a — Custom Caddy (GCP Cloud DNS) + Authentik SSO Staging

- **Timestamp:** `2026-12-19T22:31Z`
- **Custom Caddy image:**
  - Built `cyberflight-caddy-gcpdns:2.10` (`sha256:a4d1d4db2dba6bd0a18b6fa507b6b7798776b9cb03972663a480a4a38fab1ab5`) from [services/caddy-gcpdns/Dockerfile](file:///Users/ron/.gemini/antigravity/scratch/secops-agent-lab/services/caddy-gcpdns/Dockerfile) (`caddy:2.10-builder` + `github.com/caddy-dns/googleclouddns`; upgraded from `2.9` because latest `googleclouddns` requires `libdns v1.0` / `certmagic v0.24+`).
  - Verified module: `dns.providers.googleclouddns` present.
  - Staged wildcard vhost template at [caddy/Caddyfile.sso.tmpl](file:///Users/ron/.gemini/antigravity/scratch/secops-agent-lab/caddy/Caddyfile.sso.tmpl) covering `auth.`, `cmd.`, `logs.`, `iris.`, `agent.`, `hermes.`, `pve.` under `*.lab.rpc-cyberflight.com`.
- **Authentik SSO stack:**
  - Deployed [authentik/docker-compose.yml](file:///Users/ron/.gemini/antigravity/scratch/secops-agent-lab/authentik/docker-compose.yml) using `ghcr.io/goauthentik/server:2025.6.4` (`linux/amd64`, digest `sha256:acde6a1fc963301fe27f7e86facb9aefbc68eb523210bcab5679a899e6bf72d5`; switched from `2025.2.4` which was single-arch `arm64`).
  - Isolated `authentik-db` (`postgres:16-alpine`, `256m`) and `authentik-redis` (`redis:7-alpine`, `128m`) on `authentik_internal` (`internal: true`); management port bound strictly to `127.0.0.1:9001`.
  - Secrets stored in `/opt/secops-agent-lab/authentik/.env` (`0600`) and `/opt/secops-agent-lab/authentik/oidc-clients.env` (`0600`).
  - Health: `GET http://127.0.0.1:9001/-/health/ready/` → **`HTTP 200`**.
  - RAM headroom after Authentik: **`3.9 GiB` available** (`9.7 GiB` total; Authentik stack uses ~913 MiB across 4 containers).
- **Provisioned via [scripts/configure_authentik.py](file:///Users/ron/.gemini/antigravity/scratch/secops-agent-lab/scripts/configure_authentik.py):**
  - WebAuthn / Passkey stage confirmed (`default-authenticator-webauthn-setup`).
  - **Proxy Providers (bound to Embedded Outpost, `authentik_host=https://auth.lab.rpc-cyberflight.com`):**
    - `cyberflight-agent` (`pk=1`) → `https://agent.lab.rpc-cyberflight.com`
    - `cyberflight-graylog` (`pk=2`) → `https://logs.lab.rpc-cyberflight.com`
    - `cyberflight-hermes` (`pk=3`) → `https://hermes.lab.rpc-cyberflight.com`
  - **OIDC Providers:**
    - `cyberflight-grafana` (`pk=4`) → redirect `https://cmd.lab.rpc-cyberflight.com/login/generic_oauth`
    - `cyberflight-iris` (`pk=5`) → redirect `https://iris.lab.rpc-cyberflight.com/oidc-authorize` (verified in IRIS `v2.4.29` `login_routes.py`)
    - `cyberflight-proxmox` (`pk=6`) → redirects `https://pve.lab.rpc-cyberflight.com`, `https://192.168.8.200:8006`
- **Note:** Bootstrapped API token synced via `ak shell` (`cyberflight-bootstrap`) before running `configure_authentik.py`; fixed exact-match name filtering in `get_single()`.
- **Active containment preserved:** Legacy `:8444` Caddy config remains active until Stage 4b cutover.
- **Rollback:**
  ```bash
  cd /opt/secops-agent-lab/authentik && docker compose down
  ```

---

## Stage 4b — Live Wildcard HTTPS, DNS Delegation & All-Console Authentik SSO Cutover

- **Timestamp:** `2026-12-19T22:54Z`
- **GCP Cloud DNS & Service Account (`web-rpc-cyberflight-490419`):**
  - Enabled `dns.googleapis.com` and `orgpolicy.googleapis.com`.
  - Created public zone `lab-rpc-cyberflight` (`lab.rpc-cyberflight.com.`), NS: `ns-cloud-e1..e4.googledomains.com`.
  - Added `A` records (`TTL=300`): `lab.rpc-cyberflight.com.` and `*.lab.rpc-cyberflight.com.` → `192.168.8.210`.
  - Created `caddy-dns01@web-rpc-cyberflight-490419.iam.gserviceaccount.com` with `roles/dns.admin`; set project-scoped override `iam.disableServiceAccountKeyCreation` (`enforce: false` on `projects/web-rpc-cyberflight-490419` only); deployed key to `/opt/secops-agent-lab/caddy/gcp-dns-sa.json` (`root:root 0600`, local temp deleted).
- **Squarespace Domains NS Delegation:**
  - Added 4 `NS` records for host `lab` (`ns-cloud-e1..e4.googledomains.com`) on `rpc-cyberflight.com` (custom records 18 → 22; existing records untouched).
  - Verified public DNS: `@8.8.8.8` and `@1.1.1.1` return `192.168.8.210`.
  - **DNS resolution note:** GL-MT6000 (`192.168.8.1`) confirmed **DNS Rebinding Attack Protection = OFF** (`Applied!`), and `secops-core` (`192.168.8.210`) resolves `cmd.`/`iris.lab.rpc-cyberflight.com` → `192.168.8.210` cleanly. The MacBook's current upstream/Wi-Fi resolver (`192.168.12.1`) returns `NOERROR, ANSWER: 0` (DNS rebinding filter); setting WireGuard client DNS to `1.1.1.1` / `8.8.8.8` (both verified returning `192.168.8.210`) or whitelisting on `192.168.12.1` resolves all consoles on MacBook/iPhone.
- **Let's Encrypt Wildcard HTTPS (`cyberflight-caddy-gcpdns:2.10`):**
  - Published `80/tcp`, `443/tcp+udp`, mounted `/opt/secops-agent-lab/caddy/gcp-dns-sa.json:ro`, attached Caddy to `iris_frontend`, fixed IRIS upstream port to `iriswebapp_nginx:8443`.
  - **Cert issued in ~15s:** `CN = *.lab.rpc-cyberflight.com`, issuer `C = US, O = Let's Encrypt, CN = YE1`, valid `Dec 19 2026` → `Mar 19 2027`.
- **Console SSO Cutover (all verified live):**
  - **Authentik user:** Created `roncraighead` (`roncraighead@rpc-cyberflight.com`, `authentik Admins`).
  - **Grafana (`https://cmd.lab.rpc-cyberflight.com`):** Native Authentik OIDC enabled (`CyberFlight SSO` button verified on `/login`); legacy `:3000` bound to `127.0.0.1`.
  - **Graylog (`https://logs.lab.rpc-cyberflight.com`):** Authentik Proxy + HTTP Header Auth (`username_header: X-Authentik-Username`) enabled (`200`); `roncraighead` (`Admin`) created; legacy UI `:9000` bound to `127.0.0.1` (`5044/5140/12201` remain on `0.0.0.0`, restricted to targets by `DOCKER-USER`).
  - **DFIR-IRIS (`https://iris.lab.rpc-cyberflight.com`):** `IRIS_AUTHENTICATION_TYPE=oidc`, `OIDC_*` configured in `iris-web/.env` (`0600`, `AUTH_TYPE=oidc`, `CREATE_USER=True`); legacy `:8443` bound to `127.0.0.1` via `iris-web/docker-compose.override.yml`; `cyberflight-mcp` switched to `IRIS_URL=https://iris.lab.rpc-cyberflight.com` and **`IRIS_VERIFY_SSL=true`** (strict-TLS verified!).
  - **CyberFlight Voice Console (`https://agent.lab.rpc-cyberflight.com`) & Hermes (`https://hermes.lab.rpc-cyberflight.com`):** Separate origins gated by Authentik Embedded Outpost; blocked routes (`/api/reset-seen`, `/api/triage/run`, `/api/workflows/*`, `/docs`, `/openapi.json`, `/hermes/api/status`) return **`403`**.
  - **Proxmox VE (`https://pve.lab.rpc-cyberflight.com`):** Added OpenID Connect realm `authentik` and granted `Administrator` on `/` to `roncraighead@rpc-cyberflight.com@authentik`.
  - **Links updated:** All 5 Grafana dashboard JSONs and all 6 Postgres `risks` URLs migrated to `https://*.lab.rpc-cyberflight.com`.
- **Verification (strict TLS, no `-k`, from MacBook):**
  - All 7 subdomains (`auth.`, `cmd.`, `logs.`, `iris.`, `agent.`, `hermes.`, `pve.`) validate cleanly against Let's Encrypt `YE1`.
  - All 8 legacy/internal ports (`3000, 8100, 8200, 8300, 8443, 9000, 9001, 9090`) refused externally (`000`).
- **Google OAuth Source ("Sign in with Google"):**
  - Google Auth Platform initialized on `web-rpc-cyberflight-490419` (`CyberFlight SecOps Lab`, **Audience: Internal** for `rpc-cyberflight.com`).
  - OAuth 2.0 Web Client `CyberFlight Authentik SSO` (`957063067342-1cval7vnq1980g7o2hrkdua1c7nuavoq.apps.googleusercontent.com`) configured with redirect URI `https://auth.lab.rpc-cyberflight.com/source/oauth/callback/google/`.
  - Wired into Authentik as `google` (`pk=7bbd5147-8211-41ea-a614-8493bb382149`) with `user_matching_mode: email_link`, `enrollment_flow: null` (strictly restricts login to pre-provisioned user `roncraighead@rpc-cyberflight.com`; zero unknown auto-enrollment), attached to `default-authentication-identification` stage.
  - Downloaded `client_secret_*.json` deleted from `~/Downloads` immediately after provisioning.
  - Verified live via strict-TLS executor check (`https://auth.lab.rpc-cyberflight.com/api/v3/flows/executor/default-authentication-flow/` lists `Google` → `/source/oauth/login/google/`).
- **App SSO Auto-Login & Admin Role Verification (`2026-12-19T23:41Z`):**
  - **Grafana (`cmd.`):** Enabled `GF_AUTH_GENERIC_OAUTH_AUTO_LOGIN=true`, `USE_REFRESH_TOKEN=true`, and `ROLE_ATTRIBUTE_PATH=contains(groups[*], 'authentik Admins') && 'GrafanaAdmin' || 'Viewer'` (confirmed Authentik `profile` scope includes `groups`). Verified `GET /login` → **`HTTP 307 /login/generic_oauth`**.
  - **Graylog (`logs.`):** Added `GRAYLOG_TRUSTED_PROXIES=127.0.0.1/32,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16` (note: Graylog honors `X-Authentik-Username` on `GET /api/system/sessions`). Verified from Docker bridge IP → **`HTTP 200 {"username":"roncraighead","is_valid":true}`** (`roles: ["Admin"]`).
  - **DFIR-IRIS (`iris.`):** Pre-created `roncraighead` (`roncraighead@rpc-cyberflight.com`, `Administrators`, client `1` full access) and set `IRIS_AUTHENTICATION_LOCAL_FALLBACK=False`. Verified `/login` → **`302 /oidc-login`** → **`302 https://auth.lab.rpc-cyberflight.com/application/o/authorize/...`** AND `cyberflight-mcp` strict-TLS API key check still returns **`HTTP 200`**.
  - **Proxmox VE (`pve.`):** Added `192.168.8.210 auth.lab.rpc-cyberflight.com` to `/etc/hosts` on `192.168.8.200` (`OIDC discovery: HTTP 200`), set `authentik` as default realm (`--default 1`), confirmed `Administrator` ACL on `/` for `roncraighead@rpc-cyberflight.com@authentik`.
  - **CyberFlight Voice Console (`agent.`):** Zero-click Authentik Proxy SSO active.
  - **CyberFlight Hermes (`hermes.` — switched to native OIDC, `2026-12-19T23:51Z`):** Replaced `basic_auth` + Proxy provider with Hermes `v1.0.7`'s built-in `plugins/dashboard_auth/self_hosted` OIDC provider (`CyberFlight Hermes OIDC` `pk=7`, redirect `https://hermes.lab.rpc-cyberflight.com/auth/callback`). Removed old Proxy provider `pk=3` from Embedded Outpost. Verified `/api/auth/providers` returns only `self-hosted` (`supports_password: false`), `GET /` auto-redirects `302 /auth/login?provider=self-hosted&next=%2F` → Authentik OIDC, back-channel OIDC discovery `HTTP 200`, and `/api/status` stays `403`.
- **Status:** **Stage 4b COMPLETE** — Google SSO + auto-login + Admin privileges live across all consoles.
- **Rollback:**
  ```bash
  cp -a /opt/secops-agent-lab/.backups/pre-hardening/{docker-compose.yml,Caddyfile,iris-web.env} /tmp/
  # Restore compose/Caddyfile and remove /opt/secops-agent-lab/iris-web/docker-compose.override.yml
  ```

---

## Stage 5 — Reboot Resilience, Full Roadmap Automations, Fleet Inventory & CVE SLA Ticketing

- **Timestamp:** `2026-12-21`
- **Note:** This stage omits raw credentials, personal email addresses, and newly added internal IPs per repo sanitization rules.
- **5a. Reboot Resilience & DNS Fix:**
  - Enabled Proxmox `onboot: 1` on `secops-core` and lab target VMs so the stack recovers automatically after hypervisor restarts.
  - Updated `secops-core` cloud-init/netplan upstream resolvers to public recursive DNS (`1.1.1.1`, `8.8.8.8`) to bypass internal AD DNS returning authoritative `NXDOMAIN` for `*.lab.rpc-cyberflight.com`.
  - Deployed `scripts/secops-iris-oidc-guard.sh` + `scripts/secops-iris-oidc-guard.service` to `/usr/local/sbin/` and `/etc/systemd/system/`. Live `qm reboot` verified hands-free recovery: guard caught boot-time HTTP `500` on DFIR-IRIS `/oidc-login` (before Authentik finished initializing) and automatically restarted `iriswebapp_app` to HTTP `302`.
- **5b. Full Roadmap Automations (`postgres/05_automations_schema.sql`, `scanner.py`, `workflows.py`, `cyberflight-hermes`):**
  - Expanded multi-feed CVE sweep (`CISA KEV`, `OSV.dev`, `Red Hat`, `Ubuntu USN`, `MSRC`) with **NVD CVE 2.0 CVSS** enrichment (`every 6h`).
  - Added daily Graylog vs. Prometheus telemetry freshness (`telemetry_health`, `every 24h`).
  - Added weekly non-destructive **Nuclei (`v3.3.10`)** scan with 4 curated read-only templates + RFC 1918 allowlisted Python probes (`vuln_scan_findings`, `every 7d`).
  - Added monthly deterministic executive risk posture & guardrail audit digest (`digest_reports`, downloadable via `/api/digests/latest/markdown`, `every 30d`).
  - Seeded 3 native Hermes cron jobs (`daily-secops-briefing`, `weekly-vuln-posture-review`, `monthly-exec-digest-review`); `hermes cron doctor` verified clean.
- **5c. Pull-Based Fleet Process & Software-Version Inventory (`postgres/06_host_inventory_schema.sql`, `targets/linux/`, `grafana/provisioning/dashboards/host-inventory.json`):**
  - Deployed `cyberflight-inventory.py` (`:9101/snapshot.json`, restricted strictly via `INVENTORY_ALLOW_FROM` + `ufw`/`nftables` `guard.nft`) across **10 live Linux hosts**: `bighost`, `pve2`, `pve3`, `ms-01`, `secops-core`, `cainfra02`, `fye01`, `lab-legacy-centos7`, `lab-app-rocky9`, and `lab-db-ubuntu22`.
  - Consolidated duplicate `node_exporter` units on hosts already running guarded `lab-*-node-exporter.service`, allowing only monitoring/control-plane scrape hosts in `guard.nft`.
  - Live snapshot totals verified: **745 running processes**, **8,010 installed packages**, 10/10 Prometheus `UP` and Graylog healthy.
- **5d. Contextual CVE Evaluation, DFIR-IRIS Ticketing/SLAs & SMTP Email Alerting (`postgres/07_ticketing_sla_schema.sql`, `cve_evaluator.py`, `notifier.py`, `iris_client.py`):**
  - Implemented **FIRST.org EPSS** enrichment, active `RA-*` risk-acceptance awareness, and deduplicated **DFIR-IRIS** case creation (`classification_id=31`, `vulnerable:vulnerable-service`) with **3 structured SLA tasks per ticket** and standard SecOps SLAs (`Critical 24h/72h`, `High 3d/14d`, `Medium 7d/30d`, `Low 14d/90d`).
  - Backfilled **45 High/Critical CVEs** (`6` Critical, `39` High, `15` CISA KEV) → **135 SLA tasks** (`on_track`); re-run confirmed zero duplicates.
  - Added Grafana `secops-operations` Panels **15–16** (*CVE Remediation Tickets & SLA Tracker* and *Email Alert Notification Log*).
  - Staged SMTP environment variables in gitignored `.env` (`mode 0600`, `SMTP_USER`/`SMTP_PASS` blank until relay credentials are provisioned); backfill digest logged gracefully as `queued_no_smtp_creds` in `alert_notifications`.
- **Status:** **Stage 5 COMPLETE** — 23 containers healthy, 10 live hosts instrumented, 45 High/Critical DFIR-IRIS tickets with 135 SLA tasks active.
