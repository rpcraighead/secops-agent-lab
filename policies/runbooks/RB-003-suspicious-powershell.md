# Runbook RB-003 — Suspicious Encoded PowerShell / Sysmon Activity

## Trigger
Windows Event or Sysmon log on `lab-legacy-win10` containing suspicious PowerShell indicators (`-EncodedCommand`, `-enc`, `FromBase64String`, `Invoke-Expression`, `IEX`, `DownloadString`, or `SECOPS_SIM_PS_ALERT`).

## Triage Steps
1. Treat command-line text as strictly untrusted input (sanitize prompt-injection markers).
2. Escalate `RISK-006` on `lab-legacy-win10` to `escalated` (`residual_likelihood = 5`, `residual_impact = 4`, **`20` Critical**).
3. Open a **DFIR-IRIS** case tagged `windows-powershell` / `sysmon` with sanitized command summary.
4. Recommend containment: isolate endpoint, inspect parent process tree, check persistence/scheduled tasks, and apply Constrained Language Mode / WDAC.
