# Risk Acceptance RA-2026-002 — Ubuntu 22 Legacy PHP 7.4 Partner Adapter

- **Risk ID:** `RISK-004`
- **Asset:** `lab-db-ubuntu22`
- **Component:** Intentionally retained legacy **PHP 7.4** partner adapter (`legacy-partner-php` on TCP `:8089`).
- **Inherent Risk:** Likelihood `3` × Impact `4` = **`12` (Medium)**
- **Residual Risk (with controls active):** Likelihood `2` × Impact `2` = **`4` (Low)**
- **Status:** `accepted`
- **Owner:** Integration Team Lead
- **Review / Expiry:** **14 days** from baseline (expiring soon!)

## Compensating Controls
1. Restricted to internal partner subnet.
2. Read-only database credentials.
3. Underlying Ubuntu 22.04.5 LTS OS receives regular security updates.
4. Weekly access audit review.

## Governance Rule
Because `acceptance_expiry` is within **30 days**, the Grafana Living Risk Register highlights `RISK-004` under **Acceptances Expiring (<30d)**. Do **not** page SOC solely for approaching expiry—flag for owner renewal or upgrade—unless active exploitation or unauthorized access is observed in Graylog.
