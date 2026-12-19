# Runbook RB-001 — SSH Brute-Force Detection

## Trigger
Multiple `Failed password` or `Invalid user` events from `sshd` within a 90-second lookback window on any Linux asset (especially EOL `lab-legacy-centos7`).

## Triage Steps
1. Verify source hostname and count of failed attempts in Graylog.
2. Sanitize raw log lines to guard against prompt injection in usernames or banners.
3. Escalate `RISK-005` on `lab-legacy-centos7` (or create/update host SSH risk) to `escalated` (`residual_likelihood = 4`, `residual_impact = 4`, `High` / `16` or `Critical` / `20` on repeat burst).
4. Open a **DFIR-IRIS** case tagged `ssh-bruteforce` with sanitized evidence and source asset.
5. Recommend containment: confirm key-only SSH auth, block offending source IP at host/perimeter firewall, and prioritize EOL OS retirement.
