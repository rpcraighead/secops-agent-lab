param(
    [string]$CoreIp = "192.0.2.10",
    [int]$Port = 9101
)

# Installs a lightweight read-only process & installed-software inventory collector
# on Windows 10 targets, serving /snapshot.json strictly to $CoreIp.

$ErrorActionPreference = 'Continue'
$InvDir = "C:\ProgramData\SecOpsInventory"
New-Item -ItemType Directory -Force -Path $InvDir | Out-Null

$collectorScript = @"
`$InvFile = "$InvDir\snapshot.json"
`$hostname = "lab-legacy-win10"
`$os = Get-CimInstance Win32_OperatingSystem
`$listenMap = @{}
try {
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        `$pidKey = [int]`$_.OwningProcess
        if (-not `$listenMap.ContainsKey(`$pidKey)) { `$listenMap[`$pidKey] = @() }
        `$listenMap[`$pidKey] += "tcp:`$(`$_.LocalPort)"
    }
} catch {}

`$procs = @()
Get-Process | ForEach-Object {
    `$ports = ""
    if (`$listenMap.ContainsKey([int]`$_.Id)) {
        `$ports = (`$listenMap[[int]`$_.Id] | Sort-Object -Unique) -join ", "
    }
    `$procs += @{
        pid = [int]`$_.Id
        ppid = 0
        username = ""
        process_name = `$_.ProcessName
        cmdline = (`$_.Path -as [string])
        cpu_pct = 0.0
        mem_pct = 0.0
        rss_mb = [math]::Round((`$_.WorkingSet64 / 1MB), 1)
        listen_ports = `$ports
        package_name = ""
        package_version = (`$_.FileVersion -as [string])
    }
}

`$pkgs = @()
`$regPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
Get-ItemProperty `$regPaths -ErrorAction SilentlyContinue | Where-Object { `$_.DisplayName -and `$_.DisplayVersion } | ForEach-Object {
    `$pkgs += @{
        package_name = `$_.DisplayName
        version = `$_.DisplayVersion
        arch = "amd64"
        ecosystem = "Windows"
        is_running = `$false
    }
}

`$snap = @{
    hostname = `$hostname
    os_name = `$os.Caption
    kernel = `$os.Version
    arch = `$env:PROCESSOR_ARCHITECTURE
    ecosystem = "Windows"
    collected_at = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    process_count = `$procs.Count
    listening_count = (`$procs | Where-Object { `$_.listen_ports }).Count
    package_count = `$pkgs.Count
    processes = `$procs
    packages = `$pkgs
}
`$snap | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path `$InvFile -Encoding UTF8
"@
Set-Content -Path "$InvDir\collect.ps1" -Value $collectorScript -Encoding UTF8

$serverScript = @"
`$Allow = @("$CoreIp", "127.0.0.1")
`$InvFile = "$InvDir\snapshot.json"
`$listener = New-Object System.Net.HttpListener
`$listener.Prefixes.Add("http://+:$Port/")
`$listener.Start()
while (`$listener.IsListening) {
    `$ctx = `$listener.GetContext()
    `$remote = `$ctx.Request.RemoteEndPoint.Address.ToString()
    if (`$Allow -notcontains `$remote) {
        `$ctx.Response.StatusCode = 403
        `$bytes = [Text.Encoding]::UTF8.GetBytes('{"error":"forbidden"}')
    } elseif (`$ctx.Request.Url.AbsolutePath -eq "/health") {
        `$ctx.Response.StatusCode = 200
        `$bytes = [Text.Encoding]::UTF8.GetBytes('{"status":"ok"}')
    } elseif (`$ctx.Request.Url.AbsolutePath -eq "/snapshot.json" -and (Test-Path `$InvFile)) {
        `$ctx.Response.StatusCode = 200
        `$bytes = [IO.File]::ReadAllBytes(`$InvFile)
    } else {
        `$ctx.Response.StatusCode = 404
        `$bytes = [Text.Encoding]::UTF8.GetBytes('{"error":"not_found"}')
    }
    `$ctx.Response.ContentType = "application/json"
    `$ctx.Response.ContentLength64 = `$bytes.Length
    `$ctx.Response.OutputStream.Write(`$bytes, 0, `$bytes.Length)
    `$ctx.Response.OutputStream.Close()
}
"@
Set-Content -Path "$InvDir\serve.ps1" -Value $serverScript -Encoding UTF8

if (-not (Get-NetFirewallRule -Name "CyberFlight-Inventory-9101" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name "CyberFlight-Inventory-9101" -DisplayName "CyberFlight Inventory (:9101)" `
        -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress $CoreIp -Action Allow | Out-Null
}

& "$InvDir\collect.ps1"
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Unregister-ScheduledTask -TaskName "CyberFlightInventoryCollect" -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName "CyberFlightInventoryCollect" `
    -Action (New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InvDir\collect.ps1`"") `
    -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)) `
    -Principal $principal -Force | Out-Null

Unregister-ScheduledTask -TaskName "CyberFlightInventoryServe" -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName "CyberFlightInventoryServe" `
    -Action (New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InvDir\serve.ps1`"") `
    -Trigger (New-ScheduledTaskTrigger -AtStartup) `
    -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName "CyberFlightInventoryServe"
Write-Host "Windows 10 inventory agent installed (allow=$CoreIp, port=$Port)."
