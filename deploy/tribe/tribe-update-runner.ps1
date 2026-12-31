# Tribe VPN Windows silent update runner (release 148): installs a staged, already verified
# installer as LocalSystem and puts the previous installation back if the new one is not healthy.
#
# Started only by the one-shot scheduled task "\TribeVPN\Update" that Tribe-service registers
# (service/server/tribe_update_win.cpp) after it has checked the signed config, the installer's sha256
# and our signature on it, and the server's word of that moment. The service writes this file, stage.json, the installer copy, relaunch.xml and
# download.xml into a SYSTEM-only directory; nothing here comes from the app or the person. The task
# is not a child of Tribe-service, so the installer stopping that service does not stop this script.
#
# Safety by construction:
#   1. Nothing is touched before the installation that is there now passed the health check AND a
#      full copy of it (+ its uninstall registry keys and Start menu shortcut) is on disk and there
#      is enough disk space. So a copy is never taken of a damaged installation: every copy this
#      script keeps is known-good.
#   2. The new installation is accepted only if AmneziaVPN.exe has the target version, the service
#      binaries are there and Tribe-service runs from this folder; otherwise the copy is restored and
#      the service re-registered (status rolled_back), or, if even that fails, status failed.
#   3. The copy of the previous installation is removed ONLY after a restored installation passed the
#      health check, or after the new app has started and asked the service about this update. After a
#      failed restore it stays where it is,
#      the task stays registered and the restore is tried again at the next boots.
#   3a. A newer copy never overwrites a kept one. It is built beside it (previous.new), flushed to
#      disk, marked complete, and only then takes the name by two renames: the kept copy steps aside
#      (previous -> previous.old), the new one takes its place (previous.new -> previous). The kept
#      copy is deleted only with the rest, after a health check. A power cut at any point leaves at
#      least one complete copy, and the next run puts it back under the name (RecoverBackup).
#      While a copy is kept and the installation is NOT healthy, nothing new is installed: the status
#      stays failed and the restore of the kept copy keeps its boot retries.
#   4. A reboot in the middle brings the task back (boot trigger): status "installing" is finished
#      (verify or roll back) instead of being left half-done.
#   5. The app is closed before anything can be refused, and every way out of a run that the person
#      started puts something in front of them again: the app (which then asks the service for the
#      outcome and opens the download page when the update did not install), or - when there is no
#      working app to start - the download page itself.
#   6. Nothing starts without the service's permission of this very request: the file "go", renamed to
#      "started" by the runner or taken back by the service - whoever renames it first. A run that finds
#      the permission taken back touches nothing, not even the app.
#   7. Never a downgrade: a kept copy is not restored over a healthy installation of a newer version
#      (the person installed one by hand after a failed restore).
#   8. The installer and everything it starts get a temporary folder inside the SYSTEM-only stage
#      directory: what it unpacks and runs there cannot be swapped by an ordinary user.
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
$StageMaxAgeSecs = 3 * 60   # the service waits 45 s for the claim, so anything older is not its request
$RestoreBootRetries = 2

$LogFile = Join-Path $StageDir 'runner.log'
$ResultFile = Join-Path $StageDir 'result.txt'
$Installer = Join-Path $StageDir 'TribeVPN-Setup.exe'
$StageFile = Join-Path $StageDir 'stage.json'
$GoFile = Join-Path $StageDir 'go'               # the permission (WinUpdatePolicy.h kGoFile)
$StartedFile = Join-Path $StageDir 'started'     # ... claimed by the runner (kStartedFile)
$InstallingFile = Join-Path $StageDir 'installing' # ... past the point of no return (kInstallingFile). Before it
                                                 # starts a tunnel the service renames "started" itself (kYieldedFile)
$LockFile = Join-Path $StageDir 'runner.lock'    # open for as long as a runner lives (kRunnerLockFile)
$InstallerTemp = Join-Path $StageDir 'tmp'
# Everything named previous* is a rollback copy; the service never deletes these names. A copy is ONE
# folder, so that it changes its name in one rename:
#   <copy>\files\          the installation, mirrored
#   <copy>\reg\*.reg       its uninstall registry keys
#   <copy>\startmenu.lnk   its Start menu shortcut (when there was one)
#   <copy>\version.txt     the version it holds
#   <copy>\complete        written last, after everything above was flushed to disk
$Previous = Join-Path $StageDir 'previous'          # the copy a restore uses
$PreviousNew = Join-Path $StageDir 'previous.new'   # being built; never used for a restore
$PreviousOld = Join-Path $StageDir 'previous.old'   # the copy kept from before, until a health check passed
$RestoreAttemptsFile = Join-Path $StageDir 'previous-restore-attempts.txt'

$script:Version = '0.0.0'
$script:StagedAt = 0
$script:RequestId = '00000000000000000000000000000000'
$script:InstallDir = ''
$script:PreviousVersion = ''
$script:LastStatus = ''      # this run's own verdict: a file held by an antivirus does not change it
$script:Unsaved = $false     # ... and it did not reach the disk

function Log([string]$Text) {
    try { Add-Content -LiteralPath $LogFile -Value ('{0:o} {1}' -f (Get-Date), $Text) -Encoding UTF8 } catch { }
}

function WriteResult([string]$Status, [string]$Detail) {
    $line = ('{0} {1} {2} {3} {4}' -f $Status, $script:Version, $script:StagedAt, $script:RequestId, $Detail).Trim()
    # On disk before anything it announces happens: after a power cut this line decides what the next boot does.
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($line + "`r`n")
    $script:LastStatus = $Status
    $script:Unsaved = $true
    for ($i = 0; $i -lt 10 -and $script:Unsaved; $i++) {
        try {
            $stream = [System.IO.File]::Open($ResultFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
            try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
            $script:Unsaved = $false
        } catch { Log "result not written: $($_.Exception.Message)"; Wait-Secs 1 }
    }
    Log "result: $line"
    if ($script:Unsaved -and $Status -eq 'installing') {
        $script:LastStatus = ''
        throw [System.Exception]::new('refused:the state could not be written to disk')
    }
}

function ResultText { return (Get-Content -LiteralPath $ResultFile -Raw -ErrorAction Stop) }  # seam

# '' = nothing (or only a torn write) is there; 'unreadable' = something is there and cannot be read now.
function ReadResultStatus {
    if (-not (Test-Path -LiteralPath $ResultFile)) { return '' }
    for ($i = 0; $i -lt 10; $i++) {
        try {
            $line = ResultText
            if (-not $line) { return '' }
            $status = ($line.Trim() -split '\s+')[0]
            if (@('installing', 'ok', 'rolled_back', 'failed', 'refused') -cnotcontains $status) { return '' }
            return $status
        } catch { Log "result not readable: $($_.Exception.Message)"; Wait-Secs 1 }
    }
    return 'unreadable'
}

# What this run said last, otherwise what the disk says.
function CurrentStatus { if ($script:LastStatus) { return $script:LastStatus }; return (ReadResultStatus) }

function Marketing([string]$V) {
    if (-not $V) { return '' }
    $p = $V.Trim() -split '\.'
    if ($p.Count -lt 3) { return '' }
    return ('{0}.{1}.{2}' -f [int]$p[0], [int]$p[1], [int]$p[2])
}

# $A is a newer version than $B ($false when either is not a version).
function NewerThan([string]$A, [string]$B) {
    $x = Marketing $A; $y = Marketing $B
    if (-not $x -or -not $y) { return $false }
    return ([version]$x) -gt ([version]$y)
}

function NowSecs { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }  # seam

function Wait-Secs([int]$Seconds) { Start-Sleep -Seconds $Seconds }  # seam

function StartMenuLink {
    return (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\TribeVPN.lnk')
}

# Every file under $Dir is on disk, not in a cache, when this returns $true (FlushFileBuffers through
# FileStream.Flush($true)). A read-only file is opened for the flush and gets its attribute back.
function Sync-Tree([string]$Dir) {  # seam
    try {
        foreach ($file in @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Force)) {
            $readOnly = $file.IsReadOnly
            if ($readOnly) { $file.IsReadOnly = $false }
            try {
                $stream = [System.IO.File]::Open($file.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
                try { $stream.Flush($true) } finally { $stream.Dispose() }
            } finally {
                if ($readOnly) { $file.IsReadOnly = $true }
            }
        }
        return $true
    } catch {
        Log "flush of $Dir failed: $($_.Exception.Message)"
        return $false
    }
}

# One rename inside the stage directory (the same volume): the folder has the old name or the new
# one, never half of each.
function Move-Dir([string]$From, [string]$To) {  # seam
    [System.IO.Directory]::Move($From, $To)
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

# The app of the person who asked: wait for the process the service saw on the pipe, then close what is left in
# their session. Nobody else's app is ever closed (OtherPersonsApp puts the update off instead).
function CloseApp([int]$GuiPid, [int]$Session) {
    if ($GuiPid -gt 4) {
        $gui = Get-Process -Id $GuiPid -ErrorAction SilentlyContinue
        if ($gui) { [void]$gui.WaitForExit(60000) }
    }
    OurProcesses 'AmneziaVPN' | Where-Object { $_.SessionId -eq $Session } | Stop-Process -Force -ErrorAction SilentlyContinue
}

function OtherPersonsApp([int]$Session) {
    return (@(OurProcesses 'AmneziaVPN' | Where-Object { $_.SessionId -ne $Session -and $_.SessionId -ne 0 }).Count -gt 0)
}

function AppOpen { return (@(OurProcesses 'AmneziaVPN').Count -gt 0) }  # seam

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
    if ($svc.Status -ne 'Running') { return $false }
    # Running means the same process a while later: a service that dies at start is started again every
    # two seconds by the service manager and looks "Running" in between.
    $before = ServiceProcessId
    Wait-Secs 8
    $after = ServiceProcessId
    if ($before -le 0 -or $before -ne $after) { Log "service: process $before became $after"; return $false }
    return $true
}

# 0 = it does not run.
function ServiceProcessId {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.State -ne 'Running') { return 0 }
    return [int]$svc.ProcessId
}

# Every file the installer brought is there with its size: tribe-files.txt, written into the package by
# cmake/sign_binaries.cmake ("tribe-files <count>", then "<size> <path>" lines). Without the list: not proven
# when it is $Required (a version installed by this script has one), otherwise the other signs decide.
function FilesComplete([bool]$Required) {
    $list = Join-Path $script:InstallDir 'tribe-files.txt'
    if (-not (Test-Path -LiteralPath $list)) { if ($Required) { Log 'health: no file list' }; return (-not $Required) }
    $lines = @(Get-Content -LiteralPath $list -Encoding UTF8 | Where-Object { $_ })
    if ($lines.Count -lt 2 -or $lines[0] -notmatch '^tribe-files (\d+)$' -or [int]$Matches[1] -ne $lines.Count - 1) { Log 'health: the file list is cut'; return $false }
    foreach ($line in $lines[1..($lines.Count - 1)]) {
        $size, $path = $line -split ' ', 2
        $file = Get-Item -LiteralPath (Join-Path $script:InstallDir $path) -Force -ErrorAction SilentlyContinue
        if (-not $file -or $file.Length -ne [long]$size) { Log "health: $path is missing or cut"; return $false }
    }
    return $true
}

# The installation in InstallDir is complete, of version $Want, and its service runs from it.
function InstallHealthy([string]$Want) {
    foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $script:InstallDir $name))) { Log "health: $name missing"; return $false }
    }
    $have = Marketing (InstalledVersion)
    if (-not $have -or $have -ne (Marketing $Want)) { Log "health: version '$have' is not '$Want'"; return $false }
    if (-not (FilesComplete ($have -eq (Marketing $script:Version)))) { return $false }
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

# What can still write into or delete from the install folder: the installer, the maintenance tool, and the
# scripts they leave behind to finish after them (cscript, cmd).
function InstallerTools {
    $dir = $script:InstallDir.TrimEnd('\') + '\'
    @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
        $exe = [string]$_.ExecutablePath; $cmd = [string]$_.CommandLine
        $_.ProcessId -ne $PID -and (
            $exe -ieq $Installer -or
            $exe.StartsWith($InstallerTemp, [System.StringComparison]::OrdinalIgnoreCase) -or
            ($exe.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) -and $_.Name -ieq 'maintenancetool.exe') -or
            ($_.SessionId -eq 0 -and @('cscript.exe', 'wscript.exe', 'cmd.exe') -contains $_.Name -and
             ($cmd.IndexOf($script:InstallDir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
              $cmd.IndexOf($InstallerTemp, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
              $cmd -match 'uninstall[^\\]*\.vbs')))
    })
}

# $true = none of them runs. They get five minutes, then they are ended; $false = one is still there: nothing may
# be restored under it.
function WaitForInstallerTools {
    for ($i = 0; $i -lt 160; $i++) {
        try { $busy = @(InstallerTools) } catch { Log "processes: $($_.Exception.Message)"; Start-Sleep -Seconds 2; continue }
        if ($busy.Count -eq 0) { return $true }
        if ($i -ge 150) { $busy | ForEach-Object { Log "ending $($_.Name) $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
        Start-Sleep -Seconds 2
    }
    Log 'the installer or the maintenance tool still runs'
    return $false
}

# Stops and unregisters what runs from the install folder, so its files can be replaced.
function StopInstalled {
    Invoke-ScExe @('stop', $TunnelService) | Out-Null
    Invoke-ScExe @('stop', $ServiceName) | Out-Null
    Wait-Secs 2
    foreach ($n in @('Tribe-service', 'AmneziaVPN')) {
        OurProcesses $n | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    # tun2socks ends by itself once the service is gone. Killed with packets in the wintun driver it can stop Windows
    # with a blue screen (recipes/tun2socks/files/wintun_drain.go), so that is only the last resort.
    for ($i = 0; $i -lt 10 -and @(OurProcesses 'tun2socks').Count -gt 0; $i++) { Wait-Secs 1 }
    OurProcesses 'tun2socks' | Stop-Process -Force -ErrorAction SilentlyContinue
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
    # Not C:\Windows\Temp, where any user can create files and folders: the installer unpacks scripts and
    # helpers into its temporary folder and runs them as SYSTEM. Inherited by everything it starts.
    New-Item -ItemType Directory -Path $InstallerTemp -Force | Out-Null
    $env:TEMP = $InstallerTemp
    $env:TMP = $InstallerTemp
    # Its scripts start powershell.exe by name: only Windows' own folders are searched, whatever the machine PATH has.
    $sys = Join-Path $env:SystemRoot 'System32'
    $env:PATH = @($sys, $env:SystemRoot, "$sys\Wbem", "$sys\WindowsPowerShell\v1.0") -join ';'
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

# A copy of a previous installation that a restore can use: finished (its marker is written after the
# flush) and with the two executables in it.
function BackupUsable([string]$Copy = $Previous) {
    return ((Test-Path -LiteralPath (Join-Path $Copy 'complete')) -and
            (Test-Path -LiteralPath (Join-Path $Copy 'files\AmneziaVPN.exe')) -and
            (Test-Path -LiteralPath (Join-Path $Copy 'files\Tribe-service.exe')))
}

# The version a copy holds ('' = not stamped).
function BackupVersion([string]$Copy = $Previous) {
    $file = Join-Path $Copy 'version.txt'
    if (-not (Test-Path -LiteralPath $file)) { return '' }
    return ([string](Get-Content -LiteralPath $file -Raw)).Trim()
}

# After a power cut in the middle of Backup: whatever was being built is dropped (it never took the
# name, so nothing relies on it), and if the name is empty the kept copy takes it back. At every
# moment of Backup's rotation at least one complete copy exists, so this always finds one if there
# was one.
function RecoverBackup {
    RemoveIfThere @($PreviousNew)
    if (-not (BackupUsable $Previous) -and (BackupUsable $PreviousOld)) {
        RemoveIfThere @($Previous)   # an unfinished or empty leftover under the name
        if (-not (Test-Path -LiteralPath $Previous)) {
            Move-Dir $PreviousOld $Previous
            Log 'the kept copy of the previous installation took its name back (a run was cut in the middle)'
        }
    }
}

# 1. Full copy of what works now (the caller has just proven it healthy). Any failure here = refused,
#    nothing touched. The copy is built beside a kept one and takes the name by rename; the kept one
#    steps aside and is deleted only by DropBackup.
function Backup {
    RemoveIfThere @($PreviousNew)
    if (Test-Path -LiteralPath $PreviousNew) { return 'an unfinished backup could not be removed' }
    New-Item -ItemType Directory -Path (Join-Path $PreviousNew 'reg') -Force | Out-Null
    $rc = Invoke-Mirror $script:InstallDir (Join-Path $PreviousNew 'files') 2 1
    Log "backup robocopy -> $rc"
    if ($rc -ge 8) { return "backup copy failed ($rc)" }
    foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $PreviousNew "files\$name"))) { return 'backup copy incomplete' }
    }
    $i = 0
    foreach ($key in @(UninstallKeys)) {
        $file = Join-Path $PreviousNew ('reg\{0}.reg' -f $i)
        if ((Invoke-Reg @('export', $key, $file, '/y')) -ne 0) { return "registry export failed: $key" }
        Log "exported $key"
        $i++
    }
    $link = StartMenuLink
    if (Test-Path -LiteralPath $link) { Copy-Item -LiteralPath $link -Destination (Join-Path $PreviousNew 'startmenu.lnk') -Force }
    Set-Content -LiteralPath (Join-Path $PreviousNew 'version.txt') -Value $script:PreviousVersion -Encoding ASCII
    # On disk before it may take the name; the marker is the last thing written and is flushed too.
    if (-not (Sync-Tree $PreviousNew)) { return 'backup could not be written to disk' }
    Set-Content -LiteralPath (Join-Path $PreviousNew 'complete') -Value $script:RequestId -Encoding ASCII
    if (-not (Sync-Tree $PreviousNew)) { return 'backup could not be written to disk' }

    # The rotation: two renames, nothing deleted that a restore could still need.
    if (BackupUsable $Previous) {
        # The copy kept from before becomes "the one before": an older one of those goes now, while
        # the kept copy still holds the name.
        RemoveIfThere @($PreviousOld)
        if (Test-Path -LiteralPath $PreviousOld) { return 'the copy before the kept one could not be removed' }
        Move-Dir $Previous $PreviousOld
    } else {
        RemoveIfThere @($Previous)   # an unfinished or empty leftover is no copy
        if (Test-Path -LiteralPath $Previous) { return 'an unusable old backup could not be removed' }
    }
    Move-Dir $PreviousNew $Previous
    [void](Sync-Tree $Previous)   # pushes the renames to disk with the marker's flush
    RemoveIfThere @($RestoreAttemptsFile)   # the retries counted for the copy that stepped aside
    return ''
}

# 2. Put the previous installation back exactly as it was and start its service. Writes
#    rolled_back only after the restored installation passed the health check; anything else is
#    failed - and then the copy is NOT touched (DropBackup is the only place that deletes it).
function Rollback([string]$Why) {
    Log "rollback: $Why"
    if (-not (BackupUsable)) { WriteResult 'failed' "no usable copy of the previous installation; $Why"; return }
    $script:PreviousVersion = BackupVersion
    if (-not (WaitForInstallerTools)) { WriteResult 'failed' "the installer still runs; $Why"; return }
    StopInstalled
    # A mirror, not "delete, then copy": the install folder is never emptied before its content is back.
    if (Test-Path -LiteralPath (Join-Path $StageDir 'simulate-restore-failure')) {
        # Test hook for the CI smoke (only SYSTEM / Administrators can write into this directory):
        # the copy back "fails" with the services already stopped and unregistered.
        $rc = 16
    } else {
        $rc = Invoke-Mirror (Join-Path $Previous 'files') $script:InstallDir 3 2
    }
    Log "restore robocopy -> $rc"
    if ($rc -ge 8) { WriteResult 'failed' "restore copy failed ($rc); $Why"; return }
    # The failed install may have written its own uninstall entry (another key name): only the saved ones stay.
    foreach ($key in @(UninstallKeys)) {
        RemoveUninstallKey $key
        Log "removed uninstall key $key"
    }
    $registry = $true
    foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $Previous 'reg') -Filter '*.reg' -ErrorAction SilentlyContinue)) {
        $rcReg = Invoke-Reg @('import', $file.FullName)
        Log "reg import $($file.Name) -> $rcReg"
        if ($rcReg -ne 0) { $registry = $false }
    }
    $link = StartMenuLink
    $savedLink = Join-Path $Previous 'startmenu.lnk'
    if ((Test-Path -LiteralPath $savedLink) -and -not (Test-Path -LiteralPath $link)) {
        Copy-Item -LiteralPath $savedLink -Destination $link -Force -ErrorAction SilentlyContinue
    }
    RegisterService
    if ((InstallHealthy $script:PreviousVersion) -and -not $registry) {
        WriteResult 'failed' "the entry in the list of programs was not restored; $Why"
    } elseif (InstallHealthy $script:PreviousVersion) {
        WriteResult 'rolled_back' $Why
    } else {
        WriteResult 'failed' "restore not healthy; $Why"
    }
}

# After a reboot: is there a healthy installation that a kept copy must not replace? The target or
# anything newer = the update is there; another version newer than the copy = the person installed it
# by hand. Returns the status that says so, '' = the copy is still the way back.
function SettledByInstall {
    $installed = InstalledVersion
    if (-not (Marketing $installed) -or -not (InstallHealthy $installed)) { return '' }
    if ((Marketing $installed) -eq (Marketing $script:Version) -or (NewerThan $installed $script:Version)) { return 'ok' }
    if (NewerThan $installed (BackupVersion)) { return 'rolled_back' }
    return ''
}

# The copies of previous installations go here only after a restore that passed the health check. After "ok" they
# stay: that the new app starts is proven by the app itself - its first question to the service about this update
# (tribe_update_win.cpp dropKeptCopy) removes them.
function DropBackup([string]$Status) {
    if ($Status -ne 'rolled_back') {
        Log "backup kept (status '$Status')"
        return
    }
    RemoveIfThere @($Previous, $PreviousOld, $PreviousNew, $RestoreAttemptsFile)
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
    $status = CurrentStatus
    if ($PersonWaits) { try { Relaunch $status } catch { Log "relaunch: $($_.Exception.Message)" } }
    RemoveIfThere @($Installer, $InstallerTemp)
    DropBackup $status
    $attempts = RestoreAttempts
    if ($script:Unsaved -or @('ok', 'rolled_back', 'refused', 'failed') -cnotcontains $status) {
        Log 'the outcome is not on disk or not known: the next boot looks again'
    } elseif ($status -eq 'failed' -and (BackupUsable) -and $attempts -lt $RestoreBootRetries) {
        Log "restore will be tried again at the next boot ($attempts of $RestoreBootRetries used)"
    } else {
        [void](Invoke-Schtasks @('/Delete', '/TN', $RunnerTask, '/F'))
    }
    Log "runner done ($status)"
}

function Invoke-Runner {
    $lock = $null
    try {
        try {
            $lock = [System.IO.File]::Open($LockFile, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        } catch {
            Log "another runner is at work: $($_.Exception.Message)"
            return
        }
        Invoke-Locked
    } finally {
        if ($lock) { $lock.Dispose() }
    }
}

function Invoke-Locked {
    $personWaits = $false
    try {
        Log "runner start (pid $PID)"
        if (-not (Test-Path -LiteralPath $StageFile)) {
            # The service took its request back (or never finished writing it): nothing to do, ever.
            Log 'no stage record'
            [void](Invoke-Schtasks @('/Delete', '/TN', $RunnerTask, '/F'))
            return
        }
        $stage = Get-Content -LiteralPath $StageFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $script:Version = [string]$stage.version
        $script:StagedAt = [long]$stage.stagedAt
        $script:RequestId = [string]$stage.requestId
        $script:InstallDir = ([string]$stage.installDir).TrimEnd('\')
        RecoverBackup   # a run cut in the middle of a backup: the complete copy is back under its name
        $script:PreviousVersion = BackupVersion

        $status = ReadResultStatus
        if ($status -eq 'unreadable') { Log 'nothing is decided without the last result: the task stays'; return }
        if ($status -eq 'installing') {
            # The machine went down in the middle (boot trigger), or this script was killed and the service
            # started it again. Finish: keep a healthy new version, otherwise put the old one back. An app
            # that was open and had to be closed for that is given back.
            StopOurAppsInSession0
            $wasOpen = AppOpen
            $settled = SettledByInstall
            if ($settled) { WriteResult $settled 'after reboot' } else { Rollback 'interrupted by reboot' }
            Finish ($wasOpen -and -not (AppOpen))
            return
        }
        if ($status -eq 'failed' -and (BackupUsable)) {
            # A restore failed earlier and its copy was kept: try again now that nothing holds the files.
            $attempts = RestoreAttempts
            $settled = SettledByInstall
            if ($settled) {
                WriteResult $settled 'a newer version was installed by hand'
            } elseif ($attempts -lt $RestoreBootRetries) {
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
        # The permission. Whoever renames the file first decides: this run, or the service that has waited
        # too long and told the app that nothing happens.
        try {
            [System.IO.File]::Move($GoFile, $StartedFile)
        } catch {
            $claimed = (Test-Path -LiteralPath $StartedFile) -or (Test-Path -LiteralPath $InstallingFile)
            if ($claimed -and (BackupUsable) -and -not (InstallHealthy (BackupVersion))) {
                # Claimed, and the disk does not say how far that run got: the installation does.
                $settled = SettledByInstall
                if ($settled) { WriteResult $settled 'after reboot, no record of the state' } else { Rollback 'interrupted, no record of the state' }
                Finish $false
            } elseif ($claimed) {
                # Claimed by a run that ended before it installed anything (the machine went down).
                WriteResult 'refused' 'interrupted before the installation started'
                Finish $true
            } else {
                Log 'the service took the request back'
            }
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
        $session = [int]$stage.sessionId
        CloseApp ([int]$stage.guiPid) $session

        # The service hashed this copy already; check again right before running it.
        $hash = (Get-FileHash -LiteralPath $Installer -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne ([string]$stage.sha256).ToLowerInvariant()) { throw [System.Exception]::new('refused:installer hash changed') }

        # Nothing is installed over - and no rollback copy is taken of - an installation that is not
        # proven healthy NOW: complete, of a readable version, its service registered from this folder
        # and running. With a copy kept from an earlier failed restore the verdict stays "failed": the
        # kept copy is the last known-good one, it is not touched, and its restore keeps its retries.
        $installed = InstalledVersion
        if (-not (Marketing $installed) -or -not (InstallHealthy $installed)) {
            if (BackupUsable) { throw [System.Exception]::new('failed:the installation is not healthy; the kept copy of the previous installation stays') }
            throw [System.Exception]::new('refused:the installation is not healthy')
        }
        $script:PreviousVersion = $installed

        $installSize = (Get-ChildItem -LiteralPath $script:InstallDir -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        $need = [long]$installSize * 2 + (Get-Item -LiteralPath $Installer).Length + 300MB
        $free = FreeBytes
        if ($free -lt $need) { throw [System.Exception]::new("refused:not enough disk space ($free < $need)") }

        $why = Backup
        if ($why) { throw [System.Exception]::new("refused:$why") }

        # The point of no return, right before the installer stops the services. A tunnel the service started
        # since the request took the permission away by the same rename: the session stays, the update waits.
        # From here on the service starts no tunnel until this run has a verdict.
        if (OtherPersonsApp $session) { throw [System.Exception]::new('refused:later: Tribe is open for another person of this PC') }
        try {
            [System.IO.File]::Move($StartedFile, $InstallingFile)
        } catch { throw [System.Exception]::new('refused:later: a VPN session started') }
        CloseApp 0 $session   # opened again during the copy, without a tunnel: started again at the end
        WriteResult 'installing' ''
        Log "installing $($script:Version) over $($script:PreviousVersion)"
        $exit = RunInstaller
        Log "installer exit $exit"
        Wait-Secs 20  # the old uninstaller's deferred cleanup can still remove files
        StopOurAppsInSession0

        if (Test-Path -LiteralPath (Join-Path $StageDir 'simulate-failure')) {
            # Test hook for the CI smoke (only SYSTEM / Administrators can write into this directory).
            Rollback "simulated failure (installer exit $exit)"
        } elseif ($exit -eq '0' -and (WaitForInstallerTools) -and (InstallHealthy $script:Version)) {
            WriteResult 'ok' ''
        } else {
            Rollback "installer exit $exit"
        }
    } catch {
        $msg = $_.Exception.Message
        Log "error: $msg"
        if ($msg.StartsWith('refused:')) {
            WriteResult 'refused' $msg.Substring(8)
        } elseif ($msg.StartsWith('failed:')) {
            WriteResult 'failed' $msg.Substring(7)
        } elseif ((CurrentStatus) -eq 'installing') {
            try { Rollback "runner error: $msg" } catch { WriteResult 'failed' "runner error: $msg" }
        } elseif (-not (CurrentStatus)) {
            WriteResult 'refused' "runner error: $msg"
        }
    }
    Finish $personWaits
}

if ($DefineOnly) { return }
Invoke-Runner
exit 0
