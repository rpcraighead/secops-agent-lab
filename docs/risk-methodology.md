# Risk Methodology

## 5×5 Scoring Model

Every risk carries two independent 5×5 scores:

- **Inherent Risk** = `inherent_likelihood (1–5) × inherent_impact (1–5)` (range `1–25`)
- **Residual Risk** = `residual_likelihood (1–5) × residual_impact (1–5)` (range `1–25`)

| Score | Severity | Typical Action |
|---|---|---|
| `20–25` | `Critical` | Immediate escalation, DFIR-IRIS case opened, operator paging |
| `15–19` | `High` | Unaccepted high risk requires remediation plan; DFIR-IRIS case on active events |
| `8–14` | `Medium` | Scheduled remediation or documented risk acceptance |
| `1–7` | `Low` | Routine monitoring and periodic review |

## Risk Status Lifecycle

- **`unaccepted`** — No formal exception; actively tracked against SLA.
- **`accepted`** — Legacy component or customer-locked system intentionally retained with **documented compensating controls**, an **acceptance owner**, and an **expiration date** (`acceptance_expiry`).
- **`mitigating`** — Remediation in progress.
- **`escalated`** — Active threat detected or **compensating control bypassed** (flips residual score up toward inherent/critical and opens a DFIR-IRIS case).
- **`closed`** — Remediated or decommissioned.

## Why Compensating Controls Matter

Modern, patched OSes (`lab-app-rocky9`, `lab-db-ubuntu22`) deliberately retain pinned legacy software (`Java 8 / Tomcat` and `PHP 7.4 / Postgres 12`). Without policy context, a naive scanner labels both *Critical*. With `secops-ragd`, the agent understands:

- `RA-2026-001` reduces `lab-app-rocky9` Tomcat from **Inherent 16 (High)** to **Residual 6 (Low)** *only while internal isolation and egress controls hold*.
- Any JNDI lookup probe, path traversal, or unauthorized outbound egress invalidates `RA-2026-001`, automatically promoting the risk to **Residual 20 (Critical)** and opening a DFIR-IRIS case.
