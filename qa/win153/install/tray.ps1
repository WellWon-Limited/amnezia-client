# Verify the installed Tribe EXE and its registry settings on a disposable Windows CI runner.
param([switch]$PrepareOnly, [switch]$AlreadyInstalled)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Use an isolated CI VM' }
$appDir = Join-Path $env:ProgramFiles 'TribeVPN'
$exe = Join-Path $appDir 'AmneziaVPN.exe'
$key = 'HKCU:\Software\AVPN.ORG\AVPN\AvpnIntent'
if ($PrepareOnly) {
    $hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    foreach ($name in 'api.tribevpn.com','vpn.wellwon.hk') {
        Add-Content -Path $hostsFile -Encoding ascii -Value @("0.0.0.0 $name","::1 $name")
    }
    ipconfig /flushdns | Out-Null
    foreach ($program in @($exe,(Join-Path $appDir 'Tribe-service.exe'))) {
        New-NetFirewallRule -DisplayName ("Tribe offline QA " + [IO.Path]::GetFileName($program)) -Direction Outbound -Action Block -Profile Any -Program $program | Out-Null
    }
    return
}
if (-not $AlreadyInstalled) {
    if (Test-Path $appDir) { throw 'Expected a clean runner before first installation' }
    $installer = Join-Path $env:RUNNER_TEMP 'TribeVPN-qa-installer.exe'
    $installArgs = if ($env:TRIBE_QA_INSTALLER_TYPE -eq 'legacy') {
        @('/S','/ALLOWWIN10')
    } else {
        @('install','--accept-licenses','--accept-messages','--confirm-command')
    }
    $install = Start-Process -FilePath $installer -ArgumentList $installArgs -PassThru
    $null = $install.Handle
    if (-not $install.WaitForExit(170000)) { throw 'Install did not finish in time' }
    if ($install.ExitCode -ne 0 -or -not (Test-Path $exe -PathType Leaf)) { throw "Install failed: $($install.ExitCode)" }
}
foreach ($binary in @($exe,(Join-Path $appDir 'Tribe-service.exe'))) {
    $installed = Get-Item -LiteralPath $binary
    Write-Host "Installed $($installed.Name) $($installed.VersionInfo.FileVersion) SHA256=$((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash)"
}
Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue | Where-Object Path -eq $exe | ForEach-Object {
    Stop-Process -Id $_.Id -Force
    if (-not $_.WaitForExit(10000)) { throw 'Initial installer-launched application did not exit' }
}
function Read-Intent { (Get-ItemPropertyValue -Path $key -Name on -ErrorAction Stop).ToString() }
function Start-TestApp {
    $app = Start-Process -FilePath $exe -PassThru
    $until = (Get-Date).AddSeconds(50)
    do {
        Start-Sleep -Milliseconds 350
        $app.Refresh()
        if ($app.HasExited) { throw "GUI exited early: $($app.ExitCode)" }
        $stamp = (Get-ItemProperty -Path $key -Name lastRunVersion -ErrorAction SilentlyContinue).lastRunVersion
        if ($app.MainWindowHandle -ne [IntPtr]::Zero -and $stamp -eq '5.1.123.153') {
            Write-Host "GUI PID $($app.Id), session $($app.SessionId), version $stamp"
            Start-Sleep -Seconds 2
            return $app
        }
    } while ((Get-Date) -lt $until)
    throw "No GUI window and version stamp: handle $($app.MainWindowHandle), stamp $stamp"
}
$app = Start-TestApp
New-ItemProperty -Path $key -Name on -Value 'true' -PropertyType String -Force | Out-Null
Stop-Process -Id $app.Id -Force
if (-not $app.WaitForExit(10000)) { throw 'Forced stop timed out' }
if ((Read-Intent) -notin 'true','1') { throw 'Forced stop changed the seeded prior intent' }
Write-Host 'PASS forced stop preserved seeded prior intent in HKCU.'
$app = Start-TestApp
if ((Read-Intent) -notin 'true','1') { throw 'Same-version launch changed prior intent' }
& (Join-Path $PSScriptRoot 'windows-tray-menu-qa.ps1') -App $app
if (-not $app.WaitForExit(20000)) { throw 'Tray Quit did not close the tested process' }
if ((Read-Intent) -notin 'false','0') { throw "Tray Quit kept the wrong intent: $(Read-Intent)" }
Write-Host 'PASS actual Windows tray Quit closed the GUI and changed the seeded prior intent to off in HKCU.'
