# Disposable test VM only. Exercise the installed application under repeated normal closes.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Use an isolated CI VM' }
$dir = Join-Path $env:ProgramFiles 'TribeVPN'
$exe = Join-Path $dir 'AmneziaVPN.exe'
$start = Get-Date
$service = Get-CimInstance Win32_Service -Filter "Name='Tribe-service'"
if ($service.State -ne 'Running') { throw 'Service not running at start' }
for ($i = 1; $i -le 6; $i++) {
    $app = Start-Process -FilePath $exe -PassThru
    $null = $app.Handle
    $until = (Get-Date).AddSeconds(35)
    do {
        Start-Sleep -Milliseconds 400
        $app.Refresh()
        if ($app.HasExited) { throw "Early exit at $i code $($app.ExitCode)" }
    } while ($app.MainWindowHandle -eq [IntPtr]::Zero -and (Get-Date) -lt $until)
    if ($app.MainWindowHandle -eq [IntPtr]::Zero) { throw "No window at $i" }
    Start-Sleep -Seconds 3
    $app.Refresh()
    if ($app.HasExited -or !$app.Responding) { throw "Unresponsive GUI at $i" }
    & (Join-Path $PSScriptRoot 'windows-tray-menu-qa.ps1') -App $app
    if (!$app.WaitForExit(20000)) {
        $app.Refresh()
        Write-Host "GUI PID=$($app.Id) responding=$($app.Responding) window=$($app.MainWindowHandle)"
        throw "Timed out after Quit at iteration $i"
    }
    if ($app.ExitCode -ne 0) { throw "Unexpected exit at $i code $($app.ExitCode)" }
    $now = Get-CimInstance Win32_Service -Filter "Name='Tribe-service'"
    if ($now.State -ne 'Running' -or $now.ProcessId -ne $service.ProcessId) { throw "Service changed at $i" }
    Write-Host "PASS iteration=$i GUI PID=$($app.Id) service PID=$($service.ProcessId)"
}
$events = Get-WinEvent -FilterHashtable @{LogName='Application';Id=1000,1001,1002;StartTime=$start} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'AmneziaVPN.exe|Tribe-service.exe' }
if ($events) { throw 'Windows recorded a crash or hang' }
