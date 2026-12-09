# Tribe VPN Windows silent update runner (release 148): installs a staged, already verified
# installer as LocalSystem and puts the previous installation back if the new one is not healthy.
#
# Started only by the one-shot scheduled task "\TribeVPN\Update" that Tribe-service registers
# (service/server/tribe_update_win.cpp) after it has checked the signed config and the installer's
# sha256. The service writes this file, stage.json, the installer copy and relaunch.xml into a
# SYSTEM-only directory; nothing here comes from the app or the person. The task is not a child of
# Tribe-service, so the installer stopping that service does not stop this script.
#
# Safety by construction:
#   1. Nothing is touched before a full copy of the installation (+ its uninstall registry keys and
#      Start menu shortcut) exists and there is enough disk space.
#   2. The new installation is accepted only if AmneziaVPN.exe has the target version, the service
#      binaries are there and Tribe-service runs from this folder; otherwise the copy is restored and
#      the service re-registered (status rolled_back), or, if even that fails, status failed.
#   3. A reboot in the middle brings the task back (boot trigger): status "installing" is finished
#      (verify or roll back) instead of being left half-done.
# result.txt (one line, read by the service for the app): "<status> <version> <stagedAt> <detail>",
# status = ok | rolled_back | failed | refused | installing (WinUpdatePolicy.h parseRunResult).
param(
    [Parameter(Mandatory = $true)][string]$StageDir
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$RunnerTask = '\TribeVPN\Update'
$RelaunchTask = '\TribeVPN\Relaunch'
$ServiceName = 'Tribe-service'
$TunnelService = 'AmneziaWGTunnel$TribeVPN'
$InstallerArgs = @('install', '--accept-licenses', '--accept-messages', '--confirm-command', 'TribeSilentUpdate=1')
$InstallTimeoutMs = 20 * 60 * 1000

$LogFile = Join-Path $StageDir 'runner.log'
$ResultFile = Join-Path $StageDir 'result.txt'
$Installer = Join-Path $StageDir 'TribeVPN-Setup.exe'
$Previous = Join-Path $StageDir 'previous'
$PreviousReg = Join-Path $StageDir 'previous-reg'
$PreviousLink = Join-Path $StageDir 'previous-startmenu.lnk'
$StartMenuLink = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\TribeVPN.lnk'

function Log([string]$Text) {
    try { Add-Content -LiteralPath $LogFile -Value ('{0:o} {1}' -f (Get-Date), $Text) -Encoding UTF8 } catch { }
}

function WriteResult([string]$Status, [string]$Detail) {
    $line = ('{0} {1} {2} {3}' -f $Status, $script:Version, $script:StagedAt, $Detail).Trim()
    Set-Content -LiteralPath $ResultFile -Value $line -Encoding ASCII
    Log "result: $line"
}

function ReadResultStatus {
    if (-not (Test-Path -LiteralPath $ResultFile)) { return '' }
    $line = (Get-Content -LiteralPath $ResultFile -Raw -ErrorAction SilentlyContinue)
    if (-not $line) { return '' }
    return ($line.Trim() -split '\s+')[0]
}

function Invoke-ScExe([string[]]$ArgList) {
    $ErrorActionPreference = 'Continue'
    $out = & "$env:SystemRoot\System32\sc.exe" @ArgList
    Log ("sc {0} -> {1}" -f ($ArgList -join ' '), $LASTEXITCODE)
    return $out
}

function DeleteTask([string]$Name) {
    $ErrorActionPreference = 'Continue'
    & "$env:SystemRoot\System32\schtasks.exe" /Delete /TN $Name /F | Out-Null
}

function Marketing([string]$V) {
    if (-not $V) { return '' }
    $p = $V.Trim() -split '\.'
    if ($p.Count -lt 3) { return '' }
    return ('{0}.{1}.{2}' -f [int]$p[0], [int]$p[1], [int]$p[2])
}

function OurProcesses([string]$Name) {
    $prefix = $script:InstallDir.TrimEnd('\') + '\'
    @(Get-Process -Name $Name -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
    })
}

function InstalledVersion {
    $exe = Join-Path $script:InstallDir 'AmneziaVPN.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return '' }
    return [string](Get-Item -LiteralPath $exe).VersionInfo.FileVersion
}

function EnsureServiceRunning {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    if ($svc.Status -ne 'Running') {
        try { Start-Service -Name $ServiceName } catch { Log "start service: $($_.Exception.Message)" }
    }
    try { $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(30)) } catch { }
    $svc.Refresh()
    return ($svc.Status -eq 'Running')
}

# The installation in InstallDir is complete, of version $Want, and its service runs from it.
function InstallHealthy([string]$Want) {
    foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $script:InstallDir $name))) { Log "health: $name missing"; return $false }
    }
    $have = Marketing (InstalledVersion)
    if (-not $have -or $have -ne (Marketing $Want)) { Log "health: version '$have' is not '$Want'"; return $false }
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if (-not $svc -or -not $svc.PathName -or ($svc.PathName -notlike ('*' + $script:InstallDir + '\*'))) {
        Log "health: $ServiceName is not registered from $($script:InstallDir)"; return $false
    }
    if (-not (EnsureServiceRunning)) { Log "health: $ServiceName does not run"; return $false }
    return $true
}

function StopOurAppsInSession0 {
    # The installer must not leave a GUI running as SYSTEM (componentscript.js skips the launch in
    # silent mode; this is the second guard).
    OurProcesses 'AmneziaVPN' | Where-Object { $_.SessionId -eq 0 } | ForEach-Object {
        Log "stopping session-0 GUI pid $($_.Id)"; Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}

function UninstallKeys {
    $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    $tool = ($script:InstallDir.TrimEnd('\') + '\maintenancetool.exe')
    foreach ($root in $roots) {
        if (-not (Test-Path $root)) { continue }
        Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
            if (-not $p) { return }
            $u = ''
            if ($p.PSObject.Properties['UninstallString']) { $u = ([string]$p.UninstallString).Replace('/', '\') }
            $n = ''
            if ($p.PSObject.Properties['DisplayName']) { $n = [string]$p.DisplayName }
            if ($n -eq 'TribeVPN' -or $u.IndexOf($tool, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $_.Name }
        }
    }
}

# 1. Full copy of what works now. Any failure here = refused, nothing touched.
function Backup {
    if (Test-Path -LiteralPath $Previous) { Remove-Item -LiteralPath $Previous -Recurse -Force }
    if (Test-Path -LiteralPath $PreviousReg) { Remove-Item -LiteralPath $PreviousReg -Recurse -Force }
    New-Item -ItemType Directory -Path $PreviousReg -Force | Out-Null
    & "$env:SystemRoot\System32\robocopy.exe" $script:InstallDir $Previous /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    $rc = $LASTEXITCODE
    Log "backup robocopy -> $rc"
    if ($rc -ge 8) { return "backup copy failed ($rc)" }
    $copied = Join-Path $Previous 'AmneziaVPN.exe'
    if (-not (Test-Path -LiteralPath $copied)) { return 'backup copy incomplete' }
    $i = 0
    foreach ($key in @(UninstallKeys)) {
        $file = Join-Path $PreviousReg ('{0}.reg' -f $i)
        $ErrorActionPreference = 'Continue'
        & "$env:SystemRoot\System32\reg.exe" export $key $file /y | Out-Null
        $ErrorActionPreference = 'Stop'
        if ($LASTEXITCODE -ne 0) { return "registry export failed: $key" }
        Log "exported $key"
        $i++
    }
    if (Test-Path -LiteralPath $StartMenuLink) { Copy-Item -LiteralPath $StartMenuLink -Destination $PreviousLink -Force }
    return ''
}

function WaitForInstallerTools {
    # The old maintenance tool's deferred cleanup removes the whole folder after it exits; restoring
    # while it still runs would lose the restored files.
    for ($i = 0; $i -lt 60; $i++) {
        $busy = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
            $_.Path -and ($_.Path -ieq $Installer -or
                          ($_.Path.StartsWith($script:InstallDir.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase) -and
                           $_.ProcessName -ieq 'maintenancetool'))
        })
        if ($busy.Count -eq 0) { return }
        Start-Sleep -Seconds 1
    }
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -ieq $Installer } |
        Stop-Process -Force -ErrorAction SilentlyContinue
}

# 2. Put the previous installation back exactly as it was and start its service.
function Rollback([string]$Why) {
    Log "rollback: $Why"
    WaitForInstallerTools
    Invoke-ScExe @('stop', $TunnelService) | Out-Null
    Invoke-ScExe @('stop', $ServiceName) | Out-Null
    Start-Sleep -Seconds 2
    foreach ($n in @('Tribe-service', 'AmneziaVPN', 'tun2socks')) {
        OurProcesses $n | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    Invoke-ScExe @('delete', $TunnelService) | Out-Null
    Invoke-ScExe @('delete', $ServiceName) | Out-Null
    for ($i = 0; $i -lt 5 -and (Test-Path -LiteralPath $script:InstallDir); $i++) {
        Remove-Item -LiteralPath $script:InstallDir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $script:InstallDir) { Start-Sleep -Seconds 2 }
    }
    & "$env:SystemRoot\System32\robocopy.exe" $Previous $script:InstallDir /MIR /R:3 /W:2 /NFL /NDL /NJH /NJS /NP | Out-Null
    $rc = $LASTEXITCODE
    Log "restore robocopy -> $rc"
    if ($rc -ge 8) { WriteResult 'failed' "restore copy failed ($rc); $Why"; return }
    # The failed install may have written its own uninstall entry (another key name): only the saved ones stay.
    foreach ($key in @(UninstallKeys)) {
        Remove-Item -LiteralPath ('Registry::' + $key) -Recurse -Force -ErrorAction SilentlyContinue
        Log "removed uninstall key $key"
    }
    Get-ChildItem -LiteralPath $PreviousReg -Filter '*.reg' -ErrorAction SilentlyContinue | ForEach-Object {
        $ErrorActionPreference = 'Continue'
        & "$env:SystemRoot\System32\reg.exe" import $_.FullName | Out-Null
        Log "reg import $($_.Name) -> $LASTEXITCODE"
    }
    if ((Test-Path -LiteralPath $PreviousLink) -and -not (Test-Path -LiteralPath $StartMenuLink)) {
        Copy-Item -LiteralPath $PreviousLink -Destination $StartMenuLink -Force -ErrorAction SilentlyContinue
    }
    $svcExe = Join-Path $script:InstallDir 'Tribe-service.exe'
    $created = $false
    for ($i = 0; $i -lt 10 -and -not $created; $i++) {
        try {
            if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
                New-Service -Name $ServiceName -BinaryPathName ('"{0}"' -f $svcExe) -DisplayName $ServiceName `
                    -StartupType Automatic -DependsOn @('BFE', 'nsi') | Out-Null
            }
            $created = $true
        } catch {
            Log "service create: $($_.Exception.Message)"  # e.g. still "marked for deletion"
            Start-Sleep -Seconds 2
        }
    }
    Invoke-ScExe @('failure', $ServiceName, 'reset=', '100', 'actions=', 'restart/2000/restart/2000/restart/2000') | Out-Null
    if (InstallHealthy $script:PreviousVersion) {
        WriteResult 'rolled_back' $Why
    } else {
        WriteResult 'failed' "restore not healthy; $Why"
    }
}

function Relaunch {
    $ErrorActionPreference = 'Continue'
    $xml = Join-Path $StageDir 'relaunch.xml'
    if (-not (Test-Path -LiteralPath $xml)) { return }
    & "$env:SystemRoot\System32\schtasks.exe" /Create /TN $RelaunchTask /XML $xml /F | Out-Null
    & "$env:SystemRoot\System32\schtasks.exe" /Run /TN $RelaunchTask | Out-Null
    Log "relaunch requested -> $LASTEXITCODE"
    Start-Sleep -Seconds 15  # explorer.exe hands the app to the person's shell and exits
    DeleteTask $RelaunchTask
}

function Cleanup {
    foreach ($p in @($Installer, $Previous, $PreviousReg, $PreviousLink)) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# --- main ---
$script:Version = '0.0.0'
$script:StagedAt = 0
$script:InstallDir = ''
$script:PreviousVersion = ''
try {
    Log "runner start (pid $PID)"
    $stage = Get-Content -LiteralPath (Join-Path $StageDir 'stage.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:Version = [string]$stage.version
    $script:StagedAt = [long]$stage.stagedAt
    $script:InstallDir = ([string]$stage.installDir).TrimEnd('\')

    $status = ReadResultStatus
    if ($status -eq 'installing') {
        # The machine went down in the middle (boot trigger). Finish: keep a healthy new version,
        # otherwise put the old one back.
        $script:PreviousVersion = [string](Get-Content -LiteralPath (Join-Path $StageDir 'previous-version.txt') -Raw).Trim()
        StopOurAppsInSession0
        if (InstallHealthy $script:Version) { WriteResult 'ok' 'after reboot' } else { Rollback 'interrupted by reboot' }
        Cleanup
        DeleteTask $RunnerTask
        exit 0
    }
    if ($status) {
        Log "already finished ($status): boot trigger left over"
        Cleanup
        DeleteTask $RunnerTask
        exit 0
    }
    $age = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $script:StagedAt
    if ($age -lt 0 -or $age -gt 30 * 60) {
        WriteResult 'refused' 'stage too old'  # never install unasked long after the tap (e.g. at boot)
        Cleanup
        DeleteTask $RunnerTask
        exit 0
    }

    # The service hashed this copy already; check again right before running it.
    $hash = (Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -ne ([string]$stage.sha256).ToLowerInvariant()) { throw [System.Exception]::new('refused:installer hash changed') }
    foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $script:InstallDir $name))) { throw [System.Exception]::new("refused:$name not installed") }
    }
    $script:PreviousVersion = InstalledVersion
    if (-not (Marketing $script:PreviousVersion)) { throw [System.Exception]::new('refused:installed version unreadable') }
    Set-Content -LiteralPath (Join-Path $StageDir 'previous-version.txt') -Value $script:PreviousVersion -Encoding ASCII

    $installSize = (Get-ChildItem -LiteralPath $script:InstallDir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    $need = [long]$installSize * 2 + (Get-Item -LiteralPath $Installer).Length + 300MB
    $free = ([System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($StageDir))).AvailableFreeSpace
    if ($free -lt $need) { throw [System.Exception]::new("refused:not enough disk space ($free < $need)") }

    # The app quits right after the service staged this; give it a moment, then close what is left.
    $guiPid = [int]$stage.guiPid
    if ($guiPid -gt 4) {
        $gui = Get-Process -Id $guiPid -ErrorAction SilentlyContinue
        if ($gui) { [void]$gui.WaitForExit(60000) }
    }
    OurProcesses 'AmneziaVPN' | Stop-Process -Force -ErrorAction SilentlyContinue

    $why = Backup
    if ($why) { throw [System.Exception]::new("refused:$why") }

    WriteResult 'installing' ''
    Log "installing $($script:Version) over $($script:PreviousVersion)"
    $out = Join-Path $StageDir 'installer.log'
    $p = Start-Process -FilePath $Installer -ArgumentList $InstallerArgs -PassThru -NoNewWindow `
        -RedirectStandardOutput $out -RedirectStandardError "$out.err"
    $null = $p.Handle
    $exit = 'timeout'
    if ($p.WaitForExit($InstallTimeoutMs)) { $exit = [string]$p.ExitCode } else { try { $p.Kill() } catch { } }
    Log "installer exit $exit"
    Start-Sleep -Seconds 20  # the old uninstaller's deferred cleanup can still remove files
    StopOurAppsInSession0

    if (Test-Path -LiteralPath (Join-Path $StageDir 'simulate-failure')) {
        # Test hook for the CI smoke (only SYSTEM / Administrators can write into this directory).
        Rollback "simulated failure (installer exit $exit)"
    } elseif ($exit -eq '0' -and (InstallHealthy $script:Version)) {
        WriteResult 'ok' ''
    } else {
        Rollback "installer exit $exit"
    }
} catch {
    $msg = $_.Exception.Message
    Log "error: $msg"
    if ($msg.StartsWith('refused:')) {
        WriteResult 'refused' $msg.Substring(8)
    } elseif ((ReadResultStatus) -eq 'installing') {
        try { Rollback "runner error: $msg" } catch { WriteResult 'failed' "runner error: $msg" }
    } else {
        WriteResult 'refused' "runner error: $msg"
    }
}
try { Relaunch } catch { Log "relaunch: $($_.Exception.Message)" }
Cleanup
Log 'runner done'
DeleteTask $RunnerTask
exit 0
