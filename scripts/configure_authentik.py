#!/usr/bin/env python3
"""Idempotently provision CyberFlight Authentik SSO providers, apps, and outpost bindings.

Reads AUTHENTIK_BOOTSTRAP_TOKEN from /opt/secops-agent-lab/authentik/.env.
Writes generated OIDC client IDs/secrets to /opt/secops-agent-lab/authentik/oidc-clients.env (0600).
Never prints raw secrets or tokens.
"""
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = os.environ.get("AUTHENTIK_API_URL", "http://127.0.0.1:9001/api/v3").rstrip("/")
DOMAIN = os.environ.get("LAB_DOMAIN", "lab.rpc-cyberflight.com")
ENV_PATH = "/opt/secops-agent-lab/authentik/.env"
OUT_ENV = "/opt/secops-agent-lab/authentik/oidc-clients.env"


def load_env(path: str) -> dict:
    d = {}
    if not os.path.exists(path):
        return d
    for line in open(path):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"').strip("'")
    return d


env = load_env(ENV_PATH)
TOKEN = os.environ.get("AUTHENTIK_TOKEN") or env.get("AUTHENTIK_BOOTSTRAP_TOKEN", "")
assert TOKEN, "Missing AUTHENTIK_BOOTSTRAP_TOKEN"


def api(method: str, path: str, body=None):
    hdr = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/json"}
    data = None
    if body is not None:
        hdr["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(f"{BASE_URL}{path}", method=method, headers=hdr, data=data)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        raise RuntimeError(f"Authentik {method} {path} -> HTTP {e.code}: {raw[:400]}")


def get_single(path: str, slug_or_name: str, field: str = "slug"):
    q = urllib.parse.urlencode({"page_size": 200, field: slug_or_name})
    _, res = api("GET", f"{path}?{q}")
    for item in res.get("results", []):
        if item.get(field) == slug_or_name:
            return item
    return None


def main():
    # Look up default authorization & invalidation flows
    authz_flow = get_single("/flows/instances/", "default-provider-authorization-implicit-consent", "slug")
    if not authz_flow:
        _, flows = api("GET", "/flows/instances/?designation=authorization")
        authz_flow = flows["results"][0]
    inval_flow = get_single("/flows/instances/", "default-provider-invalidation-flow", "slug")
    if not inval_flow:
        _, flows = api("GET", "/flows/instances/?designation=invalidation")
        inval_flow = flows["results"][0]

    # Look up default signing key (self-signed cert) for OIDC providers
    _, certs = api("GET", "/crypto/certificatekeypairs/?has_key=true")
    signing_key = next(
        (c for c in certs.get("results", []) if "self-signed" in c.get("name", "").lower()),
        certs["results"][0] if certs.get("results") else None,
    )
    assert signing_key, "No signing certificate keypair found in Authentik"

    # Look up standard OIDC scope mappings
    _, scopes_res = api("GET", "/propertymappings/provider/scope/?page_size=50")
    scope_pks = {}
    for m in scopes_res.get("results", []):
        if m.get("scope_name") in {"openid", "email", "profile"}:
            scope_pks[m["scope_name"]] = m["pk"]
    oidc_scopes = [scope_pks[s] for s in ("openid", "email", "profile") if s in scope_pks]

    # 1. Verify WebAuthn authenticator stage exists & check default auth flow
    _, wstages = api("GET", "/stages/authenticator/webauthn/")
    if not wstages.get("results"):
        api(
            "POST",
            "/stages/authenticator/webauthn/",
            {
                "name": "cyberflight-passkey-setup",
                "friendly_name": "CyberFlight Passkey (Face ID / Touch ID)",
                "user_verification": "preferred",
                "resident_key_requirement": "preferred",
            },
        )
        print("Created WebAuthn Passkey stage: cyberflight-passkey-setup")
    else:
        print(f"WebAuthn stage already present: {wstages['results'][0]['name']}")

    # 2. Proxy Providers (Embedded Outpost forward_single)
    proxy_specs = [
        ("cyberflight-agent", "CyberFlight Voice Console", f"https://agent.{DOMAIN}"),
        ("cyberflight-graylog", "Graylog SIEM", f"https://logs.{DOMAIN}"),
    ]
    proxy_provider_pks = []
    for slug, name, ext_host in proxy_specs:
        pname = f"{name} Proxy"
        existing = get_single("/providers/proxy/", pname, "name")
        if existing:
            pk = existing["pk"]
            print(f"Proxy provider exists: {pname} (pk={pk})")
        else:
            _, created = api(
                "POST",
                "/providers/proxy/",
                {
                    "name": pname,
                    "authorization_flow": authz_flow["pk"],
                    "invalidation_flow": inval_flow["pk"],
                    "mode": "forward_single",
                    "external_host": ext_host,
                    "cookie_domain": DOMAIN,
                    "access_token_validity": "hours=12",
                },
            )
            pk = created["pk"]
            print(f"Created proxy provider: {pname} (pk={pk}) -> {ext_host}")
        proxy_provider_pks.append(pk)

        if not get_single("/core/applications/", slug, "slug"):
            api(
                "POST",
                "/core/applications/",
                {
                    "name": name,
                    "slug": slug,
                    "provider": pk,
                    "meta_launch_url": ext_host,
                    "policy_engine_mode": "any",
                },
            )
            print(f"Created application: {slug}")
        else:
            print(f"Application exists: {slug}")

    # Bind proxy providers to Embedded Outpost
    _, outposts = api("GET", "/outposts/instances/?managed=goauthentik.io/outposts/embedded")
    if outposts.get("results"):
        op = outposts["results"][0]
        merged_providers = sorted(set(op.get("providers", [])) | set(proxy_provider_pks))
        cfg = dict(op.get("config") or {})
        cfg["authentik_host"] = f"https://auth.{DOMAIN}"
        api(
            "PATCH",
            f"/outposts/instances/{op['pk']}/",
            {"providers": merged_providers, "config": cfg},
        )
        print(f"Bound {len(merged_providers)} provider(s) to Embedded Outpost (authentik_host=https://auth.{DOMAIN})")

    # 3. OAuth2 / OIDC Providers
    existing_oidc = load_env(OUT_ENV)
    oidc_specs = [
        {
            "slug": "cyberflight-grafana",
            "name": "Grafana Command Center",
            "env_prefix": "GRAFANA_OIDC",
            "launch_url": f"https://cmd.{DOMAIN}",
            "redirects": [f"https://cmd.{DOMAIN}/login/generic_oauth"],
        },
        {
            "slug": "cyberflight-iris",
            "name": "DFIR-IRIS Cases",
            "env_prefix": "IRIS_OIDC",
            "launch_url": f"https://iris.{DOMAIN}",
            "redirects": [f"https://iris.{DOMAIN}/oidc-authorize"],
        },
        {
            "slug": "cyberflight-proxmox",
            "name": "Proxmox VE",
            "env_prefix": "PVE_OIDC",
            "launch_url": f"https://pve.{DOMAIN}",
            "redirects": [f"https://pve.{DOMAIN}", "https://192.168.8.200:8006"],
        },
        {
            "slug": "cyberflight-hermes",
            "name": "CyberFlight Hermes",
            "env_prefix": "HERMES_OIDC",
            "launch_url": f"https://hermes.{DOMAIN}",
            "redirects": [f"https://hermes.{DOMAIN}/auth/callback"],
        },
    ]

    out_lines = ["# Generated Authentik OIDC client credentials (mode 0600)"]
    for spec in oidc_specs:
        pname = f"{spec['name']} OIDC"
        prov = get_single("/providers/oauth2/", pname, "name")
        cid = existing_oidc.get(f"{spec['env_prefix']}_CLIENT_ID") or f"{spec['slug']}-{secrets.token_hex(6)}"
        csec = existing_oidc.get(f"{spec['env_prefix']}_CLIENT_SECRET") or secrets.token_urlsafe(32)
        if prov:
            pk = prov["pk"]
            cid = prov.get("client_id", cid)
            csec = prov.get("client_secret", csec)
            print(f"OIDC provider exists: {pname} (pk={pk})")
        else:
            redirect_uris = [{"matching_mode": "strict", "url": u} for u in spec["redirects"]]
            _, created = api(
                "POST",
                "/providers/oauth2/",
                {
                    "name": pname,
                    "authorization_flow": authz_flow["pk"],
                    "invalidation_flow": inval_flow["pk"],
                    "client_type": "confidential",
                    "client_id": cid,
                    "client_secret": csec,
                    "redirect_uris": redirect_uris,
                    "signing_key": signing_key["pk"],
                    "property_mappings": oidc_scopes,
                    "sub_mode": "user_email",
                    "issuer_mode": "per_provider",
                    "include_claims_in_id_token": True,
                },
            )
            pk = created["pk"]
            print(f"Created OIDC provider: {pname} (pk={pk}) redirects={spec['redirects']}")

        if not get_single("/core/applications/", spec["slug"], "slug"):
            api(
                "POST",
                "/core/applications/",
                {
                    "name": spec["name"],
                    "slug": spec["slug"],
                    "provider": pk,
                    "meta_launch_url": spec["launch_url"],
                    "policy_engine_mode": "any",
                },
            )
            print(f"Created application: {spec['slug']}")
        else:
            print(f"Application exists: {spec['slug']}")

        out_lines.append(f"{spec['env_prefix']}_CLIENT_ID={cid}")
        out_lines.append(f"{spec['env_prefix']}_CLIENT_SECRET={csec}")
        out_lines.append(f"{spec['env_prefix']}_ISSUER=https://auth.{DOMAIN}/application/o/{spec['slug']}/")

    with open(OUT_ENV, "w") as f:
        f.write("\n".join(out_lines) + "\n")
    os.chmod(OUT_ENV, 0o600)
    print(f"Wrote {OUT_ENV} (mode 0600)")


if __name__ == "__main__":
    main()
