param(
    [string]$GraylogHost = "192.0.2.10",
    [int]$GelfPort = 12201
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host "=== [1/4] Install Prometheus windows_exporter (:9182) ==="
$weUrl = "https://github.com/prometheus-community/windows_exporter/releases/download/v0.29.2/windows_exporter-0.29.2-amd64.msi"
$weMsi = "$env:TEMP\windows_exporter.msi"
if (-not (Get-Service windows_exporter -ErrorAction SilentlyContinue)) {
    Invoke-WebRequest -Uri $weUrl -OutFile $weMsi -UseBasicParsing
    Start-Process msiexec.exe -Wait -ArgumentList "/i `"$weMsi`" ENABLED_COLLECTORS=cpu,cs,logical_disk,memory,net,os,service,system /qn /norestart"
    Remove-Item $weMsi -Force -ErrorAction SilentlyContinue
}
if (-not (Get-NetFirewallRule -Name "WindowsExporter-9182" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name "WindowsExporter-9182" -DisplayName "Prometheus windows_exporter" -Direction Inbound -Protocol TCP -LocalPort 9182 -Action Allow | Out-Null
}
Start-Service windows_exporter -ErrorAction SilentlyContinue

Write-Host "=== [2/4] Install Sysinternals Sysmon ==="
$sysDir = "C:\ProgramData\Sysmon"
New-Item -ItemType Directory -Force -Path $sysDir | Out-Null
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    $zip = "$env:TEMP\Sysmon.zip"
    Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath $sysDir -Force
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
    @'
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessCreate onmatch="include" />
    <NetworkConnect onmatch="exclude">
      <DestinationPort>9182</DestinationPort>
      <DestinationPort>12201</DestinationPort>
    </NetworkConnect>
    <ProcessCreate onmatch="exclude">
      <Image condition="end with">powershell.exe</Image>
    </ProcessCreate>
  </EventFiltering>
</Sysmon>
'@ | Set-Content -Path "$sysDir\sysmon-lab.xml" -Encoding UTF8
    # Keep PowerShell process creation logged (use simple default accepteula config)
    Start-Process -FilePath "$sysDir\Sysmon64.exe" -ArgumentList "-accepteula -i" -Wait -NoNewWindow
}

Write-Host "=== [3/4] Install lightweight GELF event forwarder ==="
$fwdDir = "C:\ProgramData\SecOpsForwarder"
New-Item -ItemType Directory -Force -Path $fwdDir | Out-Null
$fwdScript = @"
`$GraylogHost = "$GraylogHost"
`$GelfPort = $GelfPort
`$HostName = "lab-legacy-win10"
`$udp = New-Object System.Net.Sockets.UdpClient

function Send-Gelf(`$shortMsg, `$fullMsg, `$level = 6, `$extra = @{}) {
    `$obj = @{
        version = "1.1"
        host = `$HostName
        short_message = `$shortMsg
        full_message = `$fullMsg
        timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        level = `$level
    }
    foreach (`$k in `$extra.Keys) { `$obj["_`$k"] = `$extra[`$k] }
    `$json = `$obj | ConvertTo-Json -Compress -Depth 3
    `$bytes = [System.Text.Encoding]::UTF8.GetBytes(`$json)
    [void]`$udp.Send(`$bytes, `$bytes.Length, `$GraylogHost, `$GelfPort)
}

Send-Gelf "lab-legacy-win10 telemetry active" "SecOps GELF forwarder started -> `${GraylogHost}:`${GelfPort}" 6 @{ application_name = "secops-forwarder" }

`$lastCheck = (Get-Date).AddMinutes(-2)
while (`$true) {
    `$now = Get-Date
    foreach (`$log in @('Security', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-PowerShell/Operational')) {
        try {
            `$events = Get-WinEvent -FilterHashtable @{ LogName = `$log; StartTime = `$lastCheck } -MaxEvents 25 -ErrorAction SilentlyContinue
            foreach (`$ev in `$events) {
                `$msg = (`$ev.Message -replace "\r|\n", " ")
                if (`$msg.Length -gt 700) { `$msg = `$msg.Substring(0, 700) }
                Send-Gelf "WinEvent `$(`$ev.Id): `$(`$ev.ProviderName)" `$msg 6 @{
                    application_name = `$log
                    event_id = `$ev.Id
                }
            }
        } catch {}
    }
    # Heartbeat every 60s
    Send-Gelf "heartbeat lab-legacy-win10" "windows_exporter+sysmon active" 6 @{ application_name = "secops-heartbeat" }
    `$lastCheck = `$now
    Start-Sleep -Seconds 30
}
"@
Set-Content -Path "$fwdDir\forward-gelf.ps1" -Value $fwdScript -Encoding UTF8

# Schedule at startup via SYSTEM
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$fwdDir\forward-gelf.ps1`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Unregister-ScheduledTask -TaskName "SecOpsGelfForwarder" -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName "SecOpsGelfForwarder" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName "SecOpsGelfForwarder"

Write-Host "=== [4/4] Done ==="
Get-Service windows_exporter, Sysmon64 -ErrorAction SilentlyContinue | Format-Table -AutoSize
