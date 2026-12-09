# Tribe VPN Windows silent update runner (release 148): installs a staged, already verified
# installer as LocalSystem and puts the previous installation back if the new one is not healthy.
#
# Started only by the one-shot scheduled task "\TribeVPN\Update" that Tribe-service registers
# (service/server/tribe_update_win.cpp) after it has checked the signed config, its recency and the
# installer's sha256. The service writes this file, stage.json, the installer copy, relaunch.xml and
# download.xml into a SYSTEM-only directory; nothing here comes from the app or the person. The task
# is not a child of Tribe-service, so the installer stopping that service does not stop this script.
#
# Safety by construction:
#   1. Nothing is touched before a full copy of the installation (+ its uninstall registry keys and
#      Start menu shortcut) exists and there is enough disk space.
#   2. The new installation is accepted only if AmneziaVPN.exe has the target version, the service
#      binaries are there and Tribe-service runs from this folder; otherwise the copy is restored and
#      the service re-registered (status rolled_back), or, if even that fails, status failed.
#   3. The copy of the previous installation is removed ONLY after a new or restored installation
#      passed the health check (status ok / rolled_back). After a failed restore it stays where it is,
#      the task stays registered and the restore is tried again at the next boots; a newer copy
#      replaces an old one only once it is complete.
#   4. A reboot in the middle brings the task back (boot trigger): status "installing" is finished
#      (verify or roll back) instead of being left half-done.
#   5. The app is closed before anything can be refused, and every way out of a run that the person
#      started puts something in front of them again: the app (which then asks the service for the
#      outcome and opens the download page when the update did not install), or - when there is no
#      working app to start - the download page itself.
# result.txt (one line, read by the service at the moment the app asks):
#   "<status> <version> <stagedAt> <requestId> <detail>", status = ok | rolled_back | failed |
#   refused | installing (WinUpdatePolicy.h parseRunResult).
#
# -DefineOnly loads the functions and returns: deploy/tribe/tribe-update-runner.tests.ps1 replaces the
# few functions that touch Windows (marked "seam") and drives Invoke-Runner over a temp directory.
param(
    [Parameter(Mandatory = $true)][string]$StageDir,
    [switch]$DefineOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$RunnerTask = '\TribeVPN\Update'
$RelaunchTask = '\TribeVPN\Relaunch'
$ServiceName = 'Tribe-service'
$TunnelService = 'AmneziaWGTunnel$TribeVPN'
$InstallerArgs = @('install', '--accept-licenses', '--accept-messages', '--confirm-command', 'TribeSilentUpdate=1')
$InstallTimeoutMs = 20 * 60 * 1000
$StageMaxAgeSecs = 30 * 60
$RestoreBootRetries = 2

$LogFile = Join-Path $StageDir 'runner.log'
$ResultFile = Join-Path $StageDir 'result.txt'
$Installer = Join-Path $StageDir 'TribeVPN-Setup.exe'
# Everything named previous* is the rollback copy; the service never deletes these names.
$Previous = Join-Path $StageDir 'previous'
$PreviousReg = Join-Path $StageDir 'previous-reg'
$PreviousLink = Join-Path $StageDir 'previous-startmenu.lnk'
$PreviousVersionFile = Join-Path $StageDir 'previous-version.txt'
$PreviousNew = Join-Path $StageDir 'previous.new'
$PreviousRegNew = Join-Path $StageDir 'previous.new-reg'
$PreviousLinkNew = Join-Path $StageDir 'previous.new-startmenu.lnk'
$RestoreAttemptsFile = Join-Path $StageDir 'previous-restore-attempts.txt'

$script:Version = '0.0.0'
$script:StagedAt = 0
$script:RequestId = '00000000000000000000000000000000'
$script:InstallDir = ''
$script:PreviousVersion = ''

function Log([string]$Text) {
    try { Add-Content -LiteralPath $LogFile -Value ('{0:o} {1}' -f (Get-Date), $Text) -Encoding UTF8 } catch { }
}

function WriteResult([string]$Status, [string]$Detail) {
    $line = ('{0} {1} {2} {3} {4}' -f $Status, $script:Version, $script:StagedAt, $script:RequestId, $Detail).Trim()
    Set-Content -LiteralPath $ResultFile -Value $line -Encoding ASCII
    Log "result: $line"
}

function ReadResultStatus {
    if (-not (Test-Path -LiteralPath $ResultFile)) { return '' }
    $line = (Get-Content -LiteralPath $ResultFile -Raw -ErrorAction SilentlyContinue)
    if (-not $line) { return '' }
    return ($line.Trim() -split '\s+')[0]
}

function Marketing([string]$V) {
    if (-not $V) { return '' }
    $p = $V.Trim() -split '\.'
    if ($p.Count -lt 3) { return '' }
    return ('{0}.{1}.{2}' -f [int]$p[0], [int]$p[1], [int]$p[2])
}

function NowSecs { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }  # seam

function Wait-Secs([int]$Seconds) { Start-Sleep -Seconds $Seconds }  # seam

function StartMenuLink {
    return (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\TribeVPN.lnk')
}

# --- seams: the only functions that reach outside the stage directory and the install folder ---

function Invoke-ScExe([string[]]$ArgList) {
    $ErrorActionPreference = 'Continue'
    $out = & "$env:SystemRoot\System32\sc.exe" @ArgList
    Log ("sc {0} -> {1}" -f ($ArgList -join ' '), $LASTEXITCODE)
    return $out
}

# Task Scheduler; returns the exit code.
function Invoke-Schtasks([string[]]$ArgList) {
    $ErrorActionPreference = 'Continue'
    & "$env:SystemRoot\System32\schtasks.exe" @ArgList | Out-Null
    return $LASTEXITCODE
}

# Mirror $From into $To; returns robocopy's exit code (8 and above = something was not copied).
function Invoke-Mirror([string]$From, [string]$To, [int]$Retries, [int]$WaitSecs) {
    & "$env:SystemRoot\System32\robocopy.exe" $From $To /MIR "/R:$Retries" "/W:$WaitSecs" /NFL /NDL /NJH /NJS /NP | Out-Null
    return $LASTEXITCODE
}

# reg.exe export / import; returns the exit code.
function Invoke-Reg([string[]]$ArgList) {
    $ErrorActionPreference = 'Continue'
    & "$env:SystemRoot\System32\reg.exe" @ArgList | Out-Null
    return $LASTEXITCODE
}

function OurProcesses([string]$Name) {
    $prefix = $script:InstallDir.TrimEnd('\') + '\'
    @(Get-Process -Name $Name -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
    })
}

# The person's app: wait for the process the service saw on the pipe, then close what is left.
function CloseApp([int]$GuiPid) {
    if ($GuiPid -gt 4) {
        $gui = Get-Process -Id $GuiPid -ErrorAction SilentlyContinue
        if ($gui) { [void]$gui.WaitForExit(60000) }
    }
    OurProcesses 'AmneziaVPN' | Stop-Process -Force -ErrorAction SilentlyContinue
}

function StopOurAppsInSession0 {
    # The installer must not leave a GUI running as SYSTEM (componentscript.js skips the launch in
    # silent mode; this is the second guard).
    OurProcesses 'AmneziaVPN' | Where-Object { $_.SessionId -eq 0 } | ForEach-Object {
        Log "stopping session-0 GUI pid $($_.Id)"; Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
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

function FreeBytes {
    return ([System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($StageDir))).AvailableFreeSpace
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

function RemoveUninstallKey([string]$Key) {
    Remove-Item -LiteralPath ('Registry::' + $Key) -Recurse -Force -ErrorAction SilentlyContinue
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

# Stops and unregisters what runs from the install folder, so its files can be replaced.
function StopInstalled {
    Invoke-ScExe @('stop', $TunnelService) | Out-Null
    Invoke-ScExe @('stop', $ServiceName) | Out-Null
    Wait-Secs 2
    foreach ($n in @('Tribe-service', 'AmneziaVPN', 'tun2socks')) {
        OurProcesses $n | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    Invoke-ScExe @('delete', $TunnelService) | Out-Null
    Invoke-ScExe @('delete', $ServiceName) | Out-Null
}

function RegisterService {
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
}

# Runs the staged installer; returns its exit code as text, or 'timeout'.
function RunInstaller {
    $out = Join-Path $StageDir 'installer.log'
    $p = Start-Process -FilePath $Installer -ArgumentList $InstallerArgs -PassThru -NoNewWindow `
        -RedirectStandardOutput $out -RedirectStandardError "$out.err"
    $null = $p.Handle
    if ($p.WaitForExit($InstallTimeoutMs)) { return [string]$p.ExitCode }
    try { $p.Kill() } catch { }
    return 'timeout'
}

# --- end of seams ---

function RemoveIfThere([string[]]$Paths) {
    foreach ($p in $Paths) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# A copy of the previous installation that a restore can use.
function BackupUsable {
    return ((Test-Path -LiteralPath (Join-Path $Previous 'AmneziaVPN.exe')) -and
            (Test-Path -LiteralPath (Join-Path $Previous 'Tribe-service.exe')))
}

# 1. Full copy of what works now. Any failure here = refused, nothing touched. The copy is built
#    beside an older one (kept from a restore that failed) and replaces it only when complete.
function Backup {
    RemoveIfThere @($PreviousNew, $PreviousRegNew, $PreviousLinkNew)
    New-Item -ItemType Directory -Path $PreviousRegNew -Force | Out-Null
    $rc = Invoke-Mirror $script:InstallDir $PreviousNew 2 1
    Log "backup robocopy -> $rc"
    if ($rc -ge 8) { return "backup copy failed ($rc)" }
    foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $PreviousNew $name))) { return 'backup copy incomplete' }
    }
    $i = 0
    foreach ($key in @(UninstallKeys)) {
        $file = Join-Path $PreviousRegNew ('{0}.reg' -f $i)
        if ((Invoke-Reg @('export', $key, $file, '/y')) -ne 0) { return "registry export failed: $key" }
        Log "exported $key"
        $i++
    }
    $link = StartMenuLink
    if (Test-Path -LiteralPath $link) { Copy-Item -LiteralPath $link -Destination $PreviousLinkNew -Force }
    # Complete: now, and only now, it takes the place of an older copy.
    RemoveIfThere @($Previous, $PreviousReg, $PreviousLink, $RestoreAttemptsFile)
    if ((Test-Path -LiteralPath $Previous) -or (Test-Path -LiteralPath $PreviousReg)) { return 'old backup could not be replaced' }
    Move-Item -LiteralPath $PreviousNew -Destination $Previous
    Move-Item -LiteralPath $PreviousRegNew -Destination $PreviousReg
    if (Test-Path -LiteralPath $PreviousLinkNew) { Move-Item -LiteralPath $PreviousLinkNew -Destination $PreviousLink }
    Set-Content -LiteralPath $PreviousVersionFile -Value $script:PreviousVersion -Encoding ASCII
    return ''
}

# 2. Put the previous installation back exactly as it was and start its service. Writes
#    rolled_back only after the restored installation passed the health check; anything else is
#    failed - and then the copy is NOT touched (DropBackup is the only place that deletes it).
function Rollback([string]$Why) {
    Log "rollback: $Why"
    if (-not (BackupUsable)) { WriteResult 'failed' "no usable copy of the previous installation; $Why"; return }
    WaitForInstallerTools
    StopInstalled
    # A mirror, not "delete, then copy": the install folder is never emptied before its content is back.
    if (Test-Path -LiteralPath (Join-Path $StageDir 'simulate-restore-failure')) {
        # Test hook for the CI smoke (only SYSTEM / Administrators can write into this directory):
        # the copy back "fails" with the services already stopped and unregistered.
        $rc = 16
    } else {
        $rc = Invoke-Mirror $Previous $script:InstallDir 3 2
    }
    Log "restore robocopy -> $rc"
    if ($rc -ge 8) { WriteResult 'failed' "restore copy failed ($rc); $Why"; return }
    # The failed install may have written its own uninstall entry (another key name): only the saved ones stay.
    foreach ($key in @(UninstallKeys)) {
        RemoveUninstallKey $key
        Log "removed uninstall key $key"
    }
    Get-ChildItem -LiteralPath $PreviousReg -Filter '*.reg' -ErrorAction SilentlyContinue | ForEach-Object {
        $rcReg = Invoke-Reg @('import', $_.FullName)
        Log "reg import $($_.Name) -> $rcReg"
    }
    $link = StartMenuLink
    if ((Test-Path -LiteralPath $PreviousLink) -and -not (Test-Path -LiteralPath $link)) {
        Copy-Item -LiteralPath $PreviousLink -Destination $link -Force -ErrorAction SilentlyContinue
    }
    RegisterService
    if (InstallHealthy $script:PreviousVersion) {
        WriteResult 'rolled_back' $Why
    } else {
        WriteResult 'failed' "restore not healthy; $Why"
    }
}

# The copy of the previous installation goes ONLY here, and only for a status that was written
# after a health check passed.
function DropBackup([string]$Status) {
    if ($Status -ne 'ok' -and $Status -ne 'rolled_back') {
        Log "backup kept (status '$Status')"
        return
    }
    RemoveIfThere @($Previous, $PreviousReg, $PreviousLink, $PreviousVersionFile, $RestoreAttemptsFile,
                    $PreviousNew, $PreviousRegNew, $PreviousLinkNew)
}

# Puts something in front of the person again: the app (it then asks the service what happened and
# opens the download page itself when the update did not install), or the download page when there
# is no working app to start.
function Relaunch([string]$Status) {
    $xml = Join-Path $StageDir 'relaunch.xml'
    $appThere = Test-Path -LiteralPath (Join-Path $script:InstallDir 'AmneziaVPN.exe')
    if ($Status -eq 'failed' -or -not $appThere) { $xml = Join-Path $StageDir 'download.xml' }
    if (-not (Test-Path -LiteralPath $xml)) { Log "relaunch: $xml missing"; return }
    $rc = Invoke-Schtasks @('/Create', '/TN', $RelaunchTask, '/XML', $xml, '/F')
    if ($rc -eq 0) { $rc = Invoke-Schtasks @('/Run', '/TN', $RelaunchTask) }
    Log "relaunch ($(Split-Path -Leaf $xml)) requested -> $rc"
    Wait-Secs 15  # explorer.exe hands the app or the page to the person's shell and exits
    [void](Invoke-Schtasks @('/Delete', '/TN', $RelaunchTask, '/F'))
}

# The end of every run: files by status, and the task - kept only while a failed restore still has
# boot retries left.
function RestoreAttempts {
    if (-not (Test-Path -LiteralPath $RestoreAttemptsFile)) { return 0 }
    return [int]([string](Get-Content -LiteralPath $RestoreAttemptsFile -Raw)).Trim()
}

function Finish([bool]$PersonWaits) {
    $status = ReadResultStatus
    if ($PersonWaits) { try { Relaunch $status } catch { Log "relaunch: $($_.Exception.Message)" } }
    RemoveIfThere @($Installer)
    DropBackup $status
    $attempts = RestoreAttempts
    if ($status -eq 'failed' -and (BackupUsable) -and $attempts -lt $RestoreBootRetries) {
        Log "restore will be tried again at the next boot ($attempts of $RestoreBootRetries used)"
    } else {
        [void](Invoke-Schtasks @('/Delete', '/TN', $RunnerTask, '/F'))
    }
    Log "runner done ($status)"
}

function Invoke-Runner {
    $personWaits = $false
    try {
        Log "runner start (pid $PID)"
        $stage = Get-Content -LiteralPath (Join-Path $StageDir 'stage.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $script:Version = [string]$stage.version
        $script:StagedAt = [long]$stage.stagedAt
        $script:RequestId = [string]$stage.requestId
        $script:InstallDir = ([string]$stage.installDir).TrimEnd('\')
        if (Test-Path -LiteralPath $PreviousVersionFile) {
            $script:PreviousVersion = [string](Get-Content -LiteralPath $PreviousVersionFile -Raw).Trim()
        }

        $status = ReadResultStatus
        if ($status -eq 'installing') {
            # The machine went down in the middle (boot trigger). Finish: keep a healthy new version,
            # otherwise put the old one back.
            StopOurAppsInSession0
            if (InstallHealthy $script:Version) { WriteResult 'ok' 'after reboot' } else { Rollback 'interrupted by reboot' }
            Finish $false
            return
        }
        if ($status -eq 'failed' -and (BackupUsable)) {
            # A restore failed earlier and its copy was kept: try again now that nothing holds the files.
            $attempts = RestoreAttempts
            if ($attempts -lt $RestoreBootRetries) {
                Set-Content -LiteralPath $RestoreAttemptsFile -Value ($attempts + 1) -Encoding ASCII
                Rollback "restore retried after reboot ($($attempts + 1))"
            }
            Finish $false
            return
        }
        if ($status) {
            Log "already finished ($status): boot trigger left over"
            Finish $false
            return
        }
        $age = (NowSecs) - $script:StagedAt
        if ($age -lt 0 -or $age -gt $StageMaxAgeSecs) {
            WriteResult 'refused' 'stage too old'  # never install unasked long after the tap (e.g. at boot)
            Finish $true  # the app quit long ago; if the person is logged on they get it back
            return
        }

        # The app quits right after the service staged this. It is closed BEFORE any check below can
        # refuse, so every refusal ends with one app (re)started, never with two or none.
        $personWaits = $true
        CloseApp ([int]$stage.guiPid)

        # The service hashed this copy already; check again right before running it.
        $hash = (Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne ([string]$stage.sha256).ToLowerInvariant()) { throw [System.Exception]::new('refused:installer hash changed') }
        foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe')) {
            if (-not (Test-Path -LiteralPath (Join-Path $script:InstallDir $name))) { throw [System.Exception]::new("refused:$name not installed") }
        }
        $script:PreviousVersion = InstalledVersion
        if (-not (Marketing $script:PreviousVersion)) { throw [System.Exception]::new('refused:installed version unreadable') }

        $installSize = (Get-ChildItem -LiteralPath $script:InstallDir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        $need = [long]$installSize * 2 + (Get-Item -LiteralPath $Installer).Length + 300MB
        $free = FreeBytes
        if ($free -lt $need) { throw [System.Exception]::new("refused:not enough disk space ($free < $need)") }

        $why = Backup
        if ($why) { throw [System.Exception]::new("refused:$why") }

        WriteResult 'installing' ''
        Log "installing $($script:Version) over $($script:PreviousVersion)"
        $exit = RunInstaller
        Log "installer exit $exit"
        Wait-Secs 20  # the old uninstaller's deferred cleanup can still remove files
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
        } elseif (-not (ReadResultStatus)) {
            WriteResult 'refused' "runner error: $msg"
        }
    }
    Finish $personWaits
}

if ($DefineOnly) { return }
Invoke-Runner
exit 0
