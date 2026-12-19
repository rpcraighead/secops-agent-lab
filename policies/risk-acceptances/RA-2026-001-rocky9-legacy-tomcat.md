# Risk Acceptance RA-2026-001 — Rocky 9 Legacy Java 8 / Tomcat

- **Risk ID:** `RISK-003`
- **Asset:** `lab-app-rocky9`
- **Component:** Intentionally retained legacy **Java 8 / Apache Tomcat** runtime (`legacy-tomcat` on TCP `:8088`) supporting a customer-locked integration.
- **Inherent Risk:** Likelihood `4` × Impact `4` = **`16` (High)**
- **Residual Risk (with controls active):** Likelihood `2` × Impact `3` = **`6` (Low)**
- **Status:** `accepted`
- **Owner:** App Engineering Lead
- **Review / Expiry:** 120 days from baseline

## Why This Component Is Retained
A customer integration requires the legacy servlet API pinned to Java 8 / Tomcat. The underlying **Rocky Linux 9.9** host OS is actively patched to minimize host-level exposure while migration is scheduled.

## Mandatory Compensating Controls
1. **Network isolation:** Reachable from the internal lab segment only (no direct internet exposure).
2. **Outbound egress restriction:** The legacy Tomcat process is prohibited from making outbound connections to untrusted hosts (blocking JNDI/LDAP/RMI callbacks).
3. **Host OS hardening:** Modern Rocky Linux 9.9 base, SELinux/firewalld enabled, minimal exposed ports (`22`, `8088`, `9100`).
4. **Continuous log monitoring:** All `legacy-tomcat` events stream to Graylog for immediate anomaly detection.

## Escalation / Control-Bypass Trigger (Invalidates Acceptance)
If Graylog records **any** of the following on `lab-app-rocky9`:
- JNDI / Log4Shell probe strings (`${jndi:`, `ldap://`, `rmi://`)
- Path traversal attempts (`../`, `/etc/passwd`)
- Outbound egress policy violation (`EGRESS_BLOCKED` or `egress_violation`)

Then **`RA-2026-001` is automatically invalidated**:
- Escalate `RISK-003` to **`status = 'escalated'`**, **`residual_likelihood = 4`**, **`residual_impact = 5`**, **`residual_score = 20` (`Critical`)**.
- Open a **DFIR-IRIS incident case** citing `RB-002` and `RA-2026-001`.
- Preserve Graylog query evidence and record the decision in `agent_audit_log`.
