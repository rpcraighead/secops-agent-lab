param(
    [string]$GraylogHost = "192.0.2.10",
    [int]$GelfPort = 12201
)

# Demo Scenario: Send a benign simulated EncodedCommand PowerShell alert from lab-legacy-win10
$udp = New-Object System.Net.Sockets.UdpClient
$obj = @{
    version = "1.1"
    host = "lab-legacy-win10"
    short_message = "WinEvent 4104: Suspicious PowerShell SECOPS_SIM_PS_ALERT"
    full_message = "Simulated alert: powershell.exe -NoP -EncodedCommand <BENIGN_LAB_MARKER> SECOPS_SIM_PS_ALERT FromBase64String"
    timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    level = 3
    _application_name = "Microsoft-Windows-PowerShell/Operational"
    _event_id = 4104
}
$json = $obj | ConvertTo-Json -Compress
$bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
[void]$udp.Send($bytes, $bytes.Length, $GraylogHost, $GelfPort)
Write-Host "Sent simulated PowerShell alert from lab-legacy-win10 to ${GraylogHost}:${GelfPort}."
