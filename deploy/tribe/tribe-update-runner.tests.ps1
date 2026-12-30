# Behaviour checks of the silent update runner (tribe-update-runner.ps1) without Windows services, an
# installer or Task Scheduler: the runner is loaded with -DefineOnly, the functions that reach outside
# the stage and install folders (its "seams") are replaced by fakes over a temp directory, and
# Invoke-Runner is driven through every way out. What stays real: the runner's own decisions - what it
# copies, restores, deletes, keeps, which status it writes and what it puts in front of the person.
#
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File deploy/tribe/tribe-update-runner.tests.ps1
#      (Windows PowerShell 5.1 in CI - the version the runner runs under - or pwsh on any OS.)
# The real installer, services, registry and tasks are covered by windows-installer-smoke.ps1.
#      TRIBE_RUNNER_SCRIPT=<path> runs the same checks against another copy of the runner (how a check is
#      shown to fail on the runner as it was before a fix).
$ErrorActionPreference = 'Stop'
$RunnerScript = Join-Path $PSScriptRoot 'tribe-update-runner.ps1'
if ($env:TRIBE_RUNNER_SCRIPT) { $RunnerScript = $env:TRIBE_RUNNER_SCRIPT }
$script:Failures = @()
$script:Passed = 0

function Check($Condition, [string]$Name) {
    if ($Condition) { $script:Passed++; Write-Host "OK   $Name" }
    else { $script:Failures += $Name; Write-Host "FAIL $Name" }
}

$Id = '0123456789abcdef0123456789abcdef'

# A stage directory and an installed "previous" version, as the service leaves them.
function New-World([string]$OldVersion = '5.1.117.147', [string]$NewVersion = '5.1.118') {
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ('tribe-runner-' + [guid]::NewGuid().ToString('N'))
    $stage = Join-Path $root 'stage'
    $install = Join-Path $root 'TribeVPN'
    New-Item -ItemType Directory -Force -Path $stage, $install | Out-Null
    foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe')) {
        Set-Content -LiteralPath (Join-Path $install $name) -Value "old $name"
    }
    Set-Content -LiteralPath (Join-Path $install 'version.txt') -Value $OldVersion
    $installer = Join-Path $stage 'TribeVPN-Setup.exe'
    Set-Content -LiteralPath $installer -Value 'the staged installer'
    Set-Content -LiteralPath (Join-Path $stage 'relaunch.xml') -Value '<Task/>'
    Set-Content -LiteralPath (Join-Path $stage 'download.xml') -Value '<Task/>'
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $record = @{ requestId = $Id; version = $NewVersion; sha256 = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant();
                 guiPid = 4242; userSid = 'S-1-5-21-1-2-3-1001'; sessionId = 1; stagedAt = $now; installDir = $install; fromVersion = $OldVersion }
    ($record | ConvertTo-Json -Compress) | Set-Content -LiteralPath (Join-Path $stage 'stage.json') -Encoding ascii
    Set-Content -LiteralPath (Join-Path $stage 'go') -Value $Id -Encoding ascii   # the service's permission
    return @{
        Root = $root; Stage = $stage; Install = $install; Old = $OldVersion; New = $NewVersion; Now = $now
        Calls = New-Object System.Collections.ArrayList   # what the runner asked the outside world to do, in order
        BackupRc = 1            # robocopy exit of the backup mirror (below 8 = copied)
        RestoreRc = 1           # robocopy exit of the restore mirror
        ServiceRuns = $true     # does Tribe-service run (now, and after an install / a restore)
        FreeBytes = 100GB
        FlushFails = $false     # the backup cannot be flushed to disk
        ImportRc = 0            # reg.exe import of the saved uninstall entry
        ToolsGone = $true       # did the installer and the maintenance tool end
        ReadBlocked = $false    # result.txt is there and cannot be read (an antivirus holds it)
        Apps = @()              # running AmneziaVPN.exe of this installation: @{ Id; SessionId }
        DuringBackup = $null    # what happens on the PC while the copy is being made
        Moves = 0               # renames of copy folders so far
        CutAtMove = 0           # the power goes at this rename (0 = never): it throws and the run ends
        # what the installer does to the install folder, and its exit code
        Installer = { param($w) Set-Content -LiteralPath (Join-Path $w.Install 'version.txt') -Value ($w.New + '.148')
                               Set-Content -LiteralPath (Join-Path $w.Install 'AmneziaVPN.exe') -Value 'new app'; '0' }
    }
}

function Remove-World($W) { Remove-Item -LiteralPath $W.Root -Recurse -Force -ErrorAction SilentlyContinue }

# One run of the runner over the world, with the seams faked.
function Invoke-RunnerIn($W) {
    . $RunnerScript -StageDir $W.Stage -DefineOnly
    function Log([string]$Text) { }
    function NowSecs { return $W.Now }
    function Wait-Secs([int]$Seconds) { }
    function StartMenuLink { return (Join-Path $W.Root 'TribeVPN.lnk') }
    function Invoke-ScExe([string[]]$ArgList) { [void]$W.Calls.Add('sc ' + ($ArgList -join ' ')) }
    function Invoke-Schtasks([string[]]$ArgList) { [void]$W.Calls.Add('schtasks ' + ($ArgList -join ' ')); return 0 }
    function Invoke-Reg([string[]]$ArgList) {
        [void]$W.Calls.Add('reg ' + $ArgList[0])
        if ($ArgList[0] -eq 'export') { Set-Content -LiteralPath $ArgList[2] -Value 'saved uninstall key' }
        if ($ArgList[0] -eq 'import') { return $W.ImportRc }
        return 0
    }
    function Invoke-Mirror([string]$From, [string]$To, [int]$Retries, [int]$WaitSecs) {
        $restore = ($To -eq $W.Install)
        if ($restore) { $rc = $W.RestoreRc } else { $rc = $W.BackupRc }
        if ($restore) { [void]$W.Calls.Add("restore rc=$rc") } else { [void]$W.Calls.Add("backup rc=$rc") }
        if (-not $restore -and $W.DuringBackup) { & $W.DuringBackup $W }
        if ($rc -ge 8) { return $rc }
        if (Test-Path -LiteralPath $To) { Remove-Item -LiteralPath $To -Recurse -Force }
        Copy-Item -LiteralPath $From -Destination $To -Recurse -Force
        return $rc
    }
    $realSync = ${function:Sync-Tree}
    function Sync-Tree([string]$Dir) {
        if ($W.FlushFails) { [void]$W.Calls.Add('flush failed'); return $false }
        [void]$W.Calls.Add('flush ' + (Split-Path -Leaf $Dir))
        if ($realSync) { return (& $realSync $Dir) }
        return $true
    }
    $realMove = ${function:Move-Dir}
    function Move-Dir([string]$From, [string]$To) {
        $W.Moves = $W.Moves + 1
        if ($W.CutAtMove -gt 0 -and $W.Moves -eq $W.CutAtMove) { throw [System.Exception]::new('the power went') }
        [void]$W.Calls.Add('move ' + (Split-Path -Leaf $From) + ' -> ' + (Split-Path -Leaf $To))
        & $realMove $From $To
    }
    function OurProcesses([string]$Name) { return @($W.Apps | ForEach-Object { [pscustomobject]$_ }) }
    function CloseApp([int]$GuiPid, [int]$Session) { [void]$W.Calls.Add("close app $GuiPid session $Session") }
    function ResultText { if ($W.ReadBlocked) { throw 'the file is in use' }; return (Get-Content -LiteralPath $ResultFile -Raw) }
    function StopOurAppsInSession0 { }
    function InstalledVersion {
        $f = Join-Path $W.Install 'version.txt'
        if (-not (Test-Path -LiteralPath $f)) { return '' }
        return ([string](Get-Content -LiteralPath $f -Raw)).Trim()
    }
    function InstallHealthy([string]$Want) {
        [void]$W.Calls.Add("health $Want")
        foreach ($name in @('AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe')) {
            if (-not (Test-Path -LiteralPath (Join-Path $W.Install $name))) { return $false }
        }
        return ((Marketing (InstalledVersion)) -eq (Marketing $Want)) -and $W.ServiceRuns
    }
    function FreeBytes { return $W.FreeBytes }
    function UninstallKeys { return @('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{tribe}') }
    function RemoveUninstallKey([string]$Key) { [void]$W.Calls.Add('remove uninstall key') }
    function WaitForInstallerTools { return $W.ToolsGone }
    function StopInstalled { [void]$W.Calls.Add('stop installed') }
    function RegisterService { [void]$W.Calls.Add('register service') }
    function RunInstaller { [void]$W.Calls.Add('installer'); return (& $W.Installer $W) }
    Invoke-Runner
}

function Result($W) { return (ReadText (Join-Path $W.Stage 'result.txt')) }
function Status($W) { return ((Result $W) -split '\s+')[0] }
function Called($W, [string]$Like) { return @($W.Calls | Where-Object { $_ -like $Like }).Count }
function IndexOfCall($W, [string]$Like) {
    for ($i = 0; $i -lt $W.Calls.Count; $i++) { if ($W.Calls[$i] -like $Like) { return $i } }
    return -1
}
# A copy of a previous installation is one folder: files\, reg\, version.txt and the "complete" marker.
function CopyDir($W, [string]$Name = 'previous') { return (Join-Path $W.Stage $Name) }
function CopyFile($W, [string]$File, [string]$Name = 'previous') { return (Join-Path (Join-Path (CopyDir $W $Name) 'files') $File) }
function BackupThere($W, [string]$Name = 'previous') {
    return (Test-Path -LiteralPath (CopyFile $W 'AmneziaVPN.exe' $Name)) -and (Test-Path -LiteralPath (Join-Path (CopyDir $W $Name) 'complete'))
}
function ReadText([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    return ([string](Get-Content -LiteralPath $Path -Raw)).Trim()
}
# The app inside a copy ('' = no such copy). The second place is where the runner kept it before the
# copy became one folder: only so that these checks can also be run against that runner.
function BackupContent($W, [string]$Name = 'previous') {
    $text = ReadText (CopyFile $W 'AmneziaVPN.exe' $Name)
    if (-not $text) { $text = ReadText (Join-Path (CopyDir $W $Name) 'AmneziaVPN.exe') }
    return $text
}
function InstalledApp($W) { return (ReadText (Join-Path $W.Install 'AmneziaVPN.exe')) }
function WreckingInstaller { return { param($w) Remove-Item -LiteralPath (Join-Path $w.Install 'Tribe-service.exe') -Force
                                             Set-Content -LiteralPath (Join-Path $w.Install 'AmneziaVPN.exe') -Value 'half new'; '1' } }
# A complete copy kept from an earlier run (a restore that failed), holding $Content as its app.
function New-KeptCopy($W, [string]$Content, [string]$Name = 'previous', [string]$Version = '5.1.116.146') {
    $files = Join-Path (CopyDir $W $Name) 'files'
    New-Item -ItemType Directory -Force -Path $files, (Join-Path (CopyDir $W $Name) 'reg') | Out-Null
    foreach ($f in @('AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe')) { Set-Content -LiteralPath (Join-Path $files $f) -Value $Content }
    Set-Content -LiteralPath (Join-Path $files 'version.txt') -Value $Version
    Set-Content -LiteralPath (Join-Path (CopyDir $W $Name) 'version.txt') -Value $Version
    Set-Content -LiteralPath (Join-Path (CopyDir $W $Name) 'complete') -Value 'kept'
    # ... and where the runner kept it before the copy became one folder (see BackupContent)
    foreach ($f in @('AmneziaVPN.exe', 'Tribe-service.exe')) { Set-Content -LiteralPath (Join-Path (CopyDir $W $Name) $f) -Value $Content }
}

# --- 1. the update installs -------------------------------------------------------------------
$w = New-World
Invoke-RunnerIn $w
Check ((Result $w) -eq "ok 5.1.118 $($w.Now) $Id") 'ok: result line carries status, version, stage time and the request id'
Check ((InstalledApp $w) -eq 'new app') 'ok: the new version is installed'
Check (BackupThere $w) 'ok: the copy of the previous installation waits for the first start of the new app'
Check (-not (Test-Path -LiteralPath (Join-Path $w.Stage 'TribeVPN-Setup.exe'))) 'ok: the staged installer is removed'
Check ((IndexOfCall $w 'close app 4242*') -ge 0 -and (IndexOfCall $w 'close app 4242*') -lt (IndexOfCall $w 'backup*')) 'ok: the app is closed before the backup'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'ok: the app is relaunched'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) 'ok: the one-shot task is removed'
Remove-World $w

# --- 2. the installer fails, the restore works -------------------------------------------------
$w = New-World
$w.Installer = WreckingInstaller
Invoke-RunnerIn $w
Check ((Status $w) -eq 'rolled_back') 'rollback: status rolled_back'
Check ((InstalledApp $w) -eq 'old AmneziaVPN.exe') 'rollback: the previous app is back'
Check (Test-Path -LiteralPath (Join-Path $w.Install 'Tribe-service.exe')) 'rollback: the previous service binary is back'
Check ((Called $w 'register service') -eq 1 -and (Called $w 'reg import') -eq 1) 'rollback: service and uninstall keys re-registered'
Check (-not (BackupThere $w)) 'rollback: the copy is removed after the restored installation passed the health check'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'rollback: the app is relaunched (it shows the notice and the download page)'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) 'rollback: the one-shot task is removed'
Remove-World $w

# --- 3. F1: the installer fails AND the restore copy fails -------------------------------------
$w = New-World
$w.Installer = WreckingInstaller
$w.RestoreRc = 16
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed') 'failed restore: status failed'
Check (BackupThere $w) 'failed restore: the copy of the previous installation is KEPT'
Check ((BackupContent $w) -eq 'old AmneziaVPN.exe') 'failed restore: the kept copy is the previous version'
Check (@(Get-ChildItem -LiteralPath (Join-Path (CopyDir $w) 'reg') -Filter '*.reg' -ErrorAction SilentlyContinue).Count -eq 1) 'failed restore: the saved uninstall keys are kept'
Check ((ReadText (Join-Path (CopyDir $w) 'version.txt')) -eq $w.Old) 'failed restore: the previous version stamp is kept'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 0) 'failed restore: the task stays for a retry at the next boot'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *download.xml /F') -eq 1) 'failed restore: the person gets the download page (no working app to start)'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 0) 'failed restore: the broken app is not started'

# ... the next boot: the same task runs again, the files are free now
$w.RestoreRc = 1
$w.Calls.Clear()
Invoke-RunnerIn $w
Check ((Status $w) -eq 'rolled_back') 'boot retry: the kept copy is restored'
Check ((InstalledApp $w) -eq 'old AmneziaVPN.exe') 'boot retry: the previous app is back'
Check (-not (BackupThere $w)) 'boot retry: the copy goes only now, after the health check'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) 'boot retry: the task is removed'
Check ((Called $w 'installer') -eq 0) 'boot retry: the installer is not run again'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch*') -eq 0) 'boot retry: nothing is started in a session at boot'
Remove-World $w

# --- 4. F1: the restore copies but the restored installation is not healthy ---------------------
$w = New-World
$w.Installer = { param($x) $x.ServiceRuns = $false   # from the install on the service never comes up again
                           Remove-Item -LiteralPath (Join-Path $x.Install 'Tribe-service.exe') -Force
                           Set-Content -LiteralPath (Join-Path $x.Install 'AmneziaVPN.exe') -Value 'half new'; '1' }
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed') 'unhealthy restore: status failed'
Check (BackupThere $w) 'unhealthy restore: the copy is KEPT'
# ... the retries are bounded, and the copy outlives them
$w.Calls.Clear(); Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (BackupThere $w)) 'unhealthy restore, boot 1: still failed, copy kept'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 0) 'unhealthy restore, boot 1: one more retry is left'
$w.Calls.Clear(); Invoke-RunnerIn $w
Check ((Called $w 'restore*') -eq 1 -and (Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) 'unhealthy restore, boot 2: last retry, then the task is removed'
$w.Calls.Clear(); Invoke-RunnerIn $w
Check ((Called $w 'restore*') -eq 0) 'unhealthy restore: no retries beyond the limit'
Check (BackupThere $w) 'unhealthy restore: the copy is never deleted while nothing healthy replaced it'
Remove-World $w

# --- 5. F5: every refusal leaves the installation alone, with the app closed first and relaunched --
$w = New-World
$w.BackupRc = 8
New-KeptCopy $w 'copy kept from an earlier failed restore'
Invoke-RunnerIn $w
Check ((Status $w) -eq 'refused') 'backup failure: status refused'
Check ((Result $w) -like "refused 5.1.118 $($w.Now) $Id backup copy failed*") 'backup failure: the reason is in the result'
Check ((InstalledApp $w) -eq 'old AmneziaVPN.exe' -and (Called $w 'installer') -eq 0) 'backup failure: the installer never ran, nothing changed'
Check ((IndexOfCall $w 'close app 4242*') -ge 0 -and (IndexOfCall $w 'close app 4242*') -lt (IndexOfCall $w 'backup*')) 'backup failure: the app was closed before the refusal'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'backup failure: the app is relaunched'
Check ((BackupContent $w) -eq 'copy kept from an earlier failed restore') 'backup failure: an older kept copy is not replaced by an incomplete one'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) 'backup failure: the one-shot task is removed'
Remove-World $w

$w = New-World
$w.FreeBytes = 1MB
Invoke-RunnerIn $w
Check ((Status $w) -eq 'refused' -and (Called $w 'installer') -eq 0 -and (Called $w 'backup*') -eq 0) 'no disk space: refused before anything is copied'
Check ((Called $w 'close app 4242*') -eq 1 -and (Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'no disk space: app closed, then relaunched'
Remove-World $w

$w = New-World
Add-Content -LiteralPath (Join-Path $w.Stage 'TribeVPN-Setup.exe') -Value 'tampered'
Invoke-RunnerIn $w
Check ((Status $w) -eq 'refused' -and (Called $w 'installer') -eq 0) 'installer changed after the service hashed it: refused, not run'
Check ((Called $w 'close app 4242*') -eq 1 -and (Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'installer changed: app closed, then relaunched'
Remove-World $w

$w = New-World
$w.Now = $w.Now + 3 * 60 + 1
Invoke-RunnerIn $w
Check ((Status $w) -eq 'refused' -and (Called $w 'installer') -eq 0 -and (Called $w 'backup*') -eq 0) 'stage older than 3 min: refused, nothing touched'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'stage too old: the app is offered back to the person'
Remove-World $w

# --- 6. F1: a newer copy takes the name by rename; the kept one stays until a health check passed ----
$w = New-World
New-KeptCopy $w 'copy kept from an earlier failed restore'
Set-Content -LiteralPath (Join-Path $w.Stage 'previous-restore-attempts.txt') -Value '2'
$script:SeenAtInstall = ''; $script:OldAtInstall = ''
$w.Installer = { param($x) $script:SeenAtInstall = BackupContent $x
                           $script:OldAtInstall = BackupContent $x 'previous.old'
                           Remove-Item -LiteralPath (Join-Path $x.Install 'Tribe-service.exe') -Force; '1' }
Invoke-RunnerIn $w
Check ($script:SeenAtInstall -eq 'old AmneziaVPN.exe') 'new stage over a kept copy: at install time the copy a restore uses is the complete copy of what was installed'
Check ($script:OldAtInstall -eq 'copy kept from an earlier failed restore') 'new stage over a kept copy: the kept copy is still there at install time (stepped aside, not deleted)'
Check ((IndexOfCall $w 'flush previous.new') -ge 0 -and (IndexOfCall $w 'flush previous.new') -lt (IndexOfCall $w 'move previous -> previous.old')) 'new stage over a kept copy: the new copy is flushed to disk before any rename'
Check ((IndexOfCall $w 'move previous -> previous.old') -ge 0 -and (IndexOfCall $w 'move previous -> previous.old') -lt (IndexOfCall $w 'move previous.new -> previous')) 'new stage over a kept copy: the kept copy steps aside first, then the new one takes the name'
Check ((Status $w) -eq 'rolled_back' -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') 'new stage over a kept copy: the rollback restores from the new copy'
Check (-not (Test-Path -LiteralPath (CopyDir $w)) -and -not (Test-Path -LiteralPath (CopyDir $w 'previous.old'))) 'new stage over a kept copy: both copies go only after the restored installation passed the health check'
Remove-World $w

# ... and when the restore of the new copy fails too, BOTH stay
$w = New-World
New-KeptCopy $w 'copy kept from an earlier failed restore'
$w.Installer = WreckingInstaller
$w.RestoreRc = 16
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (BackupThere $w) -and (BackupThere $w 'previous.old')) 'second failed restore: the new copy and the older kept one both stay'
Check ((BackupContent $w 'previous.old') -eq 'copy kept from an earlier failed restore') 'second failed restore: the older kept copy is untouched'
Remove-World $w

# --- 6a. F1: a kept copy + an installation that is NOT healthy = nothing is installed over it ---------
$w = New-World
New-KeptCopy $w 'copy kept from an earlier failed restore'
Remove-Item -LiteralPath (Join-Path $w.Install 'Tribe-service.exe') -Force   # what the failed restore left behind
Set-Content -LiteralPath (Join-Path $w.Install 'AmneziaVPN.exe') -Value 'damaged'
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed') 'damaged installation + kept copy: the verdict stays failed (not a fresh update)'
Check ((Called $w 'backup*') -eq 0 -and (Called $w 'installer') -eq 0) 'damaged installation + kept copy: no copy is taken of the damaged files, the installer never runs'
Check ((BackupContent $w) -eq 'copy kept from an earlier failed restore') 'damaged installation + kept copy: the kept copy is not replaced by a copy of the damaged installation'
Check (-not (Test-Path -LiteralPath (CopyDir $w 'previous.new'))) 'damaged installation + kept copy: nothing half-built is left'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *download.xml /F') -eq 1) 'damaged installation + kept copy: the person gets the download page'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 0) 'damaged installation + kept copy: the task stays - the kept copy is restored at the next boot'
# ... the next boot restores the kept copy
$w.Calls.Clear(); Invoke-RunnerIn $w
Check ((Status $w) -eq 'rolled_back' -and (InstalledApp $w) -eq 'copy kept from an earlier failed restore') 'damaged installation + kept copy, next boot: the kept copy is restored'
Remove-World $w

# ... the service not running is "not healthy" too, with the files all there
$w = New-World
New-KeptCopy $w 'copy kept from an earlier failed restore'
$w.ServiceRuns = $false
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (Called $w 'backup*') -eq 0 -and (BackupContent $w) -eq 'copy kept from an earlier failed restore') 'service down + kept copy: failed, the kept copy stays, nothing is copied'
Remove-World $w

# ... and with no kept copy an unhealthy installation is refused before anything is copied
$w = New-World
$w.ServiceRuns = $false
Invoke-RunnerIn $w
Check ((Result $w) -like "refused 5.1.118 $($w.Now) $Id the installation is not healthy*") 'unhealthy installation, no kept copy: refused with the reason'
Check ((Called $w 'backup*') -eq 0 -and (Called $w 'installer') -eq 0 -and -not (Test-Path -LiteralPath (CopyDir $w))) 'unhealthy installation, no kept copy: no copy is taken, the installer never runs'
Check ((IndexOfCall $w 'close app 4242*') -ge 0 -and (Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'unhealthy installation, no kept copy: app closed, then relaunched'
Remove-World $w

# --- 6b. F1: the rotation is crash-safe - a power cut at either rename leaves a complete copy ------
foreach ($cut in 1, 2) {
    $w = New-World
    New-KeptCopy $w 'copy kept from an earlier failed restore'
    $w.CutAtMove = $cut
    Invoke-RunnerIn $w
    $complete = @('previous', 'previous.old', 'previous.new' | Where-Object { BackupThere $w $_ })
    Check ($complete.Count -ge 1) "power cut at rename ${cut}: at least one complete copy is on disk ($($complete -join ', '))"
    Check ((Called $w 'installer') -eq 0 -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') "power cut at rename ${cut}: the installer never ran, the installation is untouched"
    # ... the next run (a new stage; the service wiped result.txt) finds a usable copy under the name
    Remove-Item -LiteralPath (Join-Path $w.Stage 'result.txt'), (Join-Path $w.Stage 'started') -Force -ErrorAction SilentlyContinue
    Set-Content -LiteralPath (Join-Path $w.Stage 'go') -Value $Id -Encoding ascii
    Set-Content -LiteralPath (Join-Path $w.Stage 'TribeVPN-Setup.exe') -Value 'the staged installer'
    $w.CutAtMove = 0; $w.Moves = 0; $w.Calls.Clear()
    $script:KeptAtInstall = ''
    $w.Installer = { param($x) $script:KeptAtInstall = (@('previous', 'previous.old' | Where-Object { BackupThere $x $_ } | ForEach-Object { BackupContent $x $_ }) -join '|')
                               Remove-Item -LiteralPath (Join-Path $x.Install 'Tribe-service.exe') -Force; '1' }
    Invoke-RunnerIn $w
    Check ($script:KeptAtInstall -eq 'old AmneziaVPN.exe|copy kept from an earlier failed restore') "power cut at rename ${cut}, next run: the copy of the installation AND the kept copy are both there at install time"
    Check ((Status $w) -eq 'rolled_back' -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') "power cut at rename ${cut}, next run: update, failure, rollback all work"
    Remove-World $w
}

# ... a copy that was being built when the power went is never used for a restore
$w = New-World
New-Item -ItemType Directory -Force -Path (Join-Path (CopyDir $w 'previous.new') 'files') | Out-Null
Set-Content -LiteralPath (CopyFile $w 'AmneziaVPN.exe' 'previous.new') -Value 'half a copy'
Set-Content -LiteralPath (CopyFile $w 'Tribe-service.exe' 'previous.new') -Value 'half a copy'
Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "installing 5.1.118 $($w.Now) $Id" -Encoding ASCII
Set-Content -LiteralPath (Join-Path $w.Install 'version.txt') -Value '5.1.0'   # not the target: unhealthy
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (Called $w 'restore*') -eq 0 -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') 'half-built copy: never restored from (it has no marker and never took the name)'
Remove-World $w

# ... a copy without its marker under the name is not a copy; the kept one takes the name back
$w = New-World
New-KeptCopy $w 'copy kept from an earlier failed restore' 'previous.old'
New-Item -ItemType Directory -Force -Path (Join-Path (CopyDir $w) 'files') | Out-Null
Set-Content -LiteralPath (CopyFile $w 'AmneziaVPN.exe') -Value 'no marker'
Set-Content -LiteralPath (CopyFile $w 'Tribe-service.exe') -Value 'no marker'
Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "failed 5.1.118 $($w.Now) $Id restore copy failed" -Encoding ASCII
Remove-Item -LiteralPath (Join-Path $w.Install 'Tribe-service.exe') -Force
Invoke-RunnerIn $w
Check ((Status $w) -eq 'rolled_back' -and (InstalledApp $w) -eq 'copy kept from an earlier failed restore') 'unmarked copy under the name: the restore uses the kept complete copy instead'
Remove-World $w

# --- 6c. F1: a backup that cannot be flushed to disk never takes the name ---------------------------
$w = New-World
New-KeptCopy $w 'copy kept from an earlier failed restore'
$w.FlushFails = $true
Invoke-RunnerIn $w
Check ((Result $w) -like "refused 5.1.118 $($w.Now) $Id backup could not be written to disk*") 'backup not on disk: refused with the reason'
Check ($w.Moves -eq 0 -and (BackupContent $w) -eq 'copy kept from an earlier failed restore') 'backup not on disk: nothing is renamed, the kept copy stays under the name'
Check ((Called $w 'installer') -eq 0 -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') 'backup not on disk: the installer never ran'
Remove-World $w

# --- 6d. F1: the health check comes before the copy on every fresh run -------------------------------
$w = New-World
Invoke-RunnerIn $w
Check ((IndexOfCall $w "health $($w.Old)") -ge 0 -and (IndexOfCall $w "health $($w.Old)") -lt (IndexOfCall $w 'backup*')) 'plain update: the installation is proven healthy before a copy of it is taken'
Check ((Status $w) -eq 'ok' -and (IndexOfCall $w 'flush previous.new') -ge 0) 'plain update: the copy is flushed to disk before the installer'
Check ((IndexOfCall $w 'flush previous.new') -lt (IndexOfCall $w 'installer') -and (IndexOfCall $w 'move previous.new -> previous') -lt (IndexOfCall $w 'installer')) 'plain update: the copy has its name before the installer runs'
Remove-World $w

# --- 7. a reboot in the middle of the install ----------------------------------------------------
$w = New-World
Invoke-RunnerIn $w   # a normal run leaves ok; rewind it to "installing" with the copy in place
New-KeptCopy $w 'old copy' 'previous' $w.Old
Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "installing 5.1.118 $($w.Now) $Id" -Encoding ASCII
$w.Calls.Clear(); Invoke-RunnerIn $w
Check ((Result $w) -eq "ok 5.1.118 $($w.Now) $Id after reboot") 'reboot mid-install, new version healthy: ok'
Check (BackupThere $w) 'reboot mid-install, healthy: the copy waits for the first start of the new app'
Remove-World $w

$w = New-World
New-Item -ItemType Directory -Force -Path (CopyDir $w) | Out-Null
Copy-Item -LiteralPath $w.Install -Destination (Join-Path (CopyDir $w) 'files') -Recurse
Set-Content -LiteralPath (Join-Path (CopyDir $w) 'version.txt') -Value $w.Old
Set-Content -LiteralPath (Join-Path (CopyDir $w) 'complete') -Value 'kept'
Remove-Item -LiteralPath (Join-Path $w.Install 'Tribe-service.exe') -Force   # the install was cut half-way
Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "installing 5.1.118 $($w.Now) $Id" -Encoding ASCII
Invoke-RunnerIn $w
Check ((Status $w) -eq 'rolled_back' -and (Test-Path -LiteralPath (Join-Path $w.Install 'Tribe-service.exe'))) 'reboot mid-install, half-installed: rolled back'
Check ((Called $w 'installer') -eq 0) 'reboot mid-install: the installer is not run again'
Remove-World $w

# --- 8. a restore without a usable copy never empties the install folder ------------------------
$w = New-World
Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "installing 5.1.118 $($w.Now) $Id" -Encoding ASCII
New-Item -ItemType Directory -Force -Path (CopyDir $w) | Out-Null   # an EMPTY copy
Set-Content -LiteralPath (Join-Path $w.Install 'version.txt') -Value '5.1.0'           # not the target: unhealthy
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (Called $w 'restore*') -eq 0 -and (Called $w 'stop installed') -eq 0) 'no usable copy: nothing is mirrored over the install folder, nothing is stopped'
Check (Test-Path -LiteralPath (Join-Path $w.Install 'AmneziaVPN.exe')) 'no usable copy: the install folder is left as it is'
Remove-World $w

# --- 9. the permission: exactly one of the runner and the service gets it ------------------------
$w = New-World
Invoke-RunnerIn $w
Check ((Test-Path -LiteralPath (Join-Path $w.Stage 'installing')) -and -not (Test-Path -LiteralPath (Join-Path $w.Stage 'go'))) 'claim: the runner renames "go" to "started" and then to "installing"'
Check ((ReadText (Join-Path $w.Stage 'installing')) -eq $Id) 'claim: ... and it is the permission of this request'
Remove-World $w

# the service waited too long, took the permission back and told the app that nothing happens
$w = New-World
Move-Item -LiteralPath (Join-Path $w.Stage 'go') -Destination (Join-Path $w.Stage 'revoked')
Invoke-RunnerIn $w
Check ((Called $w 'close app*') -eq 0 -and (Called $w 'schtasks*Relaunch*') -eq 0) 'permission taken back: the open app is neither closed nor started again'
Check ((Called $w 'installer') -eq 0 -and (Called $w 'backup*') -eq 0 -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') 'permission taken back: nothing is installed or copied'
Check ((Result $w) -eq '') 'permission taken back: no result is written (the service has answered already)'
Remove-World $w

$w = New-World
Remove-Item -LiteralPath (Join-Path $w.Stage 'stage.json'), (Join-Path $w.Stage 'go')
Invoke-RunnerIn $w
Check ((Result $w) -eq '' -and (Called $w 'close app*') -eq 0 -and (Called $w 'installer') -eq 0) 'no stage record: nothing happens'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) 'no stage record: a leftover task is removed'
Remove-World $w

# the machine went down after the claim and before the installer
$w = New-World
Move-Item -LiteralPath (Join-Path $w.Stage 'go') -Destination (Join-Path $w.Stage 'started')
Invoke-RunnerIn $w
Check ((Result $w) -eq "refused 5.1.118 $($w.Now) $Id interrupted before the installation started") 'reboot before the installer: refused, never installed unasked after a boot'
Check ((Called $w 'installer') -eq 0 -and (Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) 'reboot before the installer: the installer never runs, the task is removed'
Check ((Called $w 'schtasks /Create /TN \TribeVPN\Relaunch /XML *relaunch.xml /F') -eq 1) 'reboot before the installer: the app is given back'
Remove-World $w

# the machine went down in the installer and the line "installing" never reached the disk (or came back as
# garbage): the installation itself says what to do
foreach ($line in @('', "`0`0`0`0", 'instal')) {
    $w = New-World
    Move-Item -LiteralPath (Join-Path $w.Stage 'go') -Destination (Join-Path $w.Stage 'started')
    New-KeptCopy $w 'copy taken before the installer' 'previous' $w.Old
    Remove-Item -LiteralPath (Join-Path $w.Install 'Tribe-service.exe')
    if ($line) { Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value $line -Encoding ASCII }
    Invoke-RunnerIn $w
    Check ((Status $w) -eq 'rolled_back' -and (InstalledApp $w) -eq 'copy taken before the installer') "power cut, no record of the state ($($line.Length) bytes): the broken installation is restored"
    Remove-World $w
}
$w = New-World
Move-Item -LiteralPath (Join-Path $w.Stage 'go') -Destination (Join-Path $w.Stage 'started')
New-KeptCopy $w 'copy taken before the installer' 'previous' $w.Old
Invoke-RunnerIn $w
Check ((Status $w) -eq 'refused' -and (Called $w 'restore*') -eq 0 -and (Called $w 'stop installed') -eq 0) 'power cut before the installer: a healthy installation is left alone'
Remove-World $w

# a second runner while one is at work
$w = New-World
$held = [System.IO.File]::Open((Join-Path $w.Stage 'runner.lock'), [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
Invoke-RunnerIn $w
Check ($w.Calls.Count -eq 0 -and (Test-Path -LiteralPath (Join-Path $w.Stage 'go')) -and (Result $w) -eq '') 'a second runner touches nothing, not even the permission'
$held.Dispose()
Remove-World $w

# --- 10. never a downgrade: what the person installed by hand is not replaced by a kept copy --------
foreach ($case in @(@{ v = '5.1.118.148'; s = 'ok'; n = 'the target version' }, @{ v = '5.1.119.149'; s = 'ok'; n = 'a newer version' },
                    @{ v = '5.1.117.147'; s = 'rolled_back'; n = 'a version between the copy and the target' })) {
    $w = New-World
    New-KeptCopy $w 'copy kept from a failed restore' 'previous' '5.1.116.146'
    Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "failed 5.1.118 $($w.Now) $Id restore copy failed" -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $w.Install 'version.txt') -Value $case.v
    Set-Content -LiteralPath (Join-Path $w.Install 'AmneziaVPN.exe') -Value 'installed by hand'
    Invoke-RunnerIn $w
    Check ((Status $w) -eq $case.s -and (InstalledApp $w) -eq 'installed by hand' -and (Called $w 'restore*') -eq 0 -and (Called $w 'stop installed') -eq 0) "boot retry, $($case.n) installed by hand: left alone"
    Check ((BackupThere $w) -eq ($case.s -eq 'ok') -and (Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 1) "boot retry, $($case.n) installed by hand: the task goes, the old copy too unless the app has still to prove itself"
    Remove-World $w
}
# ... the same version as the copy, healthy: the restore may finish its work (files it had not copied)
$w = New-World
New-KeptCopy $w 'copy kept from a failed restore' 'previous' $w.Old
Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "failed 5.1.118 $($w.Now) $Id restore copy failed" -Encoding ASCII
Invoke-RunnerIn $w
Check ((Status $w) -eq 'rolled_back' -and (Called $w 'restore*') -eq 1) 'boot retry over the same version as the copy: restored'
Remove-World $w

# --- 12. a VPN session started while the copy was being made wins: nothing is installed -----------------
$w = New-World
$w.DuringBackup = { param($w) Move-Item -LiteralPath (Join-Path $w.Stage 'started') -Destination (Join-Path $w.Stage 'yielded') }   # what the service does before it starts a tunnel
Invoke-RunnerIn $w
Check ((Result $w) -eq "refused 5.1.118 $($w.Now) $Id later: a VPN session started") 'a session during the copy: the update is put off'
Check ((Called $w 'installer') -eq 0 -and (Called $w 'stop installed') -eq 0 -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') 'a session during the copy: no service is stopped, nothing is installed'
Remove-World $w
$w = New-World
$w.Installer = { param($w) $script:MarkAtInstall = (Test-Path -LiteralPath (Join-Path $w.Stage 'installing')) -and -not (Test-Path -LiteralPath (Join-Path $w.Stage 'started'))
                           Set-Content -LiteralPath (Join-Path $w.Install 'version.txt') -Value ($w.New + '.148'); '0' }
Invoke-RunnerIn $w
Check ($script:MarkAtInstall) 'the installer starts only after the runner took the mark the service would have taken for a tunnel'
Remove-World $w

# --- 13. another person's app: not closed, the update waits ------------------------------------------
$w = New-World
$w.Apps = @(@{ Id = 77; SessionId = 2 })
Invoke-RunnerIn $w
Check ((Result $w) -eq "refused 5.1.118 $($w.Now) $Id later: Tribe is open for another person of this PC") 'another session runs the app: the update is put off'
Check ((Called $w 'installer') -eq 0 -and (Called $w 'close app*session 2') -eq 0) 'another session runs the app: it is not closed'
Remove-World $w
$w = New-World
$w.Apps = @(@{ Id = 78; SessionId = 1 })
Invoke-RunnerIn $w
Check ((Status $w) -eq 'ok' -and (Called $w 'close app 4242 session 1') -eq 1) 'the same person''s app is closed and the update goes on'
Remove-World $w

# --- 14. never a restore while the installer or the maintenance tool can still delete files ------------
$w = New-World
$w.Installer = (WreckingInstaller)
$w.ToolsGone = $false
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (Called $w 'restore*') -eq 0 -and (BackupThere $w)) 'the installer still runs: nothing is restored, the copy stays'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 0) 'the installer still runs: the next boot restores'
$w.ToolsGone = $true
Invoke-RunnerIn $w
Check ((Status $w) -eq 'rolled_back' -and (InstalledApp $w) -eq 'old AmneziaVPN.exe') '... and it does'
Remove-World $w

# --- 15. a result that cannot be read decides nothing ----------------------------------------------------
$w = New-World
New-KeptCopy $w 'kept' 'previous' $w.Old
Set-Content -LiteralPath (Join-Path $w.Stage 'result.txt') -Value "failed 5.1.118 $($w.Now) $Id restore copy failed" -Encoding ASCII
$w.ReadBlocked = $true
Invoke-RunnerIn $w
Check ((Called $w 'schtasks*') -eq 0 -and (Called $w 'restore*') -eq 0 -and (BackupThere $w)) 'unreadable result: the recovery task and the copy stay, nothing is touched'
Remove-World $w
$w = New-World
$w.Installer = (WreckingInstaller); $w.RestoreRc = 16; $w.ReadBlocked = $true   # ... already while this very run ends
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 0) 'failed restore, result unreadable at the end: the recovery task stays'
Remove-World $w

# --- 16. the uninstall entry did not come back ------------------------------------------------------------
$w = New-World
$w.Installer = (WreckingInstaller); $w.ImportRc = 1
Invoke-RunnerIn $w
Check ((Status $w) -eq 'failed' -and (BackupThere $w) -and (Called $w 'register service') -eq 1) 'registry import failed: not a success, the saved entry stays, the service runs'
Check ((Called $w 'schtasks /Delete /TN \TribeVPN\Update /F') -eq 0) 'registry import failed: tried again at the next boot'
Remove-World $w

# --- 17. the whole set of files, and the copy until the new app has started -----------------------------------
$w = New-World
Invoke-RunnerIn $w
Check ((Status $w) -eq 'ok' -and (BackupThere $w)) 'installed: the copy of the previous version stays until the new app has started (the service drops it then)'
. $RunnerScript -StageDir $w.Stage -DefineOnly
function Log([string]$Text) { }
$script:InstallDir = $w.Install
Check (-not (FilesComplete $true)) 'file list: a new version without its list is not proven complete'
Check (FilesComplete $false) 'file list: a version from before the lists is judged by the other signs'
New-Item -ItemType Directory -Force -Path (Join-Path $w.Install 'plugins') | Out-Null
Set-Content -LiteralPath (Join-Path $w.Install 'tun2socks.exe') -Value 'abc' -NoNewline -Encoding ASCII
Set-Content -LiteralPath (Join-Path $w.Install 'plugins\q.dll'.Replace('\', [System.IO.Path]::DirectorySeparatorChar)) -Value 'abcd' -NoNewline -Encoding ASCII
$list = Join-Path $w.Install 'tribe-files.txt'
Set-Content -LiteralPath $list -Value @('tribe-files 2', '3 tun2socks.exe', '4 plugins/q.dll') -Encoding ASCII
Check (FilesComplete $true) 'file list: every file is there with its size'
Set-Content -LiteralPath (Join-Path $w.Install 'tun2socks.exe') -Value '' -NoNewline -Encoding ASCII
Check (-not (FilesComplete $true)) 'file list: a cut file is a broken installation'
Remove-Item -LiteralPath (Join-Path $w.Install 'tun2socks.exe')
Check (-not (FilesComplete $false)) 'file list: a quarantined file is a broken installation'
Set-Content -LiteralPath $list -Value @('tribe-files 2', '4 plugins/q.dll') -Encoding ASCII
Check (-not (FilesComplete $true)) 'file list: a cut list proves nothing'
Remove-World $w

# --- 11. the real installer seam: its temporary folder is inside the protected directory -------------
$source = Get-Content -LiteralPath $RunnerScript -Raw
$body = $source.Substring($source.IndexOf('function RunInstaller'))
$at = $body.IndexOf('$env:TEMP = $InstallerTemp')
Check ($at -gt 0 -and $at -lt $body.IndexOf('Start-Process') -and $body.IndexOf('$env:TMP = $InstallerTemp') -lt $body.IndexOf('Start-Process')) 'the installer never unpacks into a folder ordinary users can write to'

Check ($body.IndexOf('$env:PATH = ') -gt 0 -and $body.IndexOf('$env:PATH = ') -lt $body.IndexOf('Start-Process')) 'the installer finds system tools only in the folders of Windows'

Write-Host ''
if ($script:Failures.Count -gt 0) {
    Write-Host "$($script:Failures.Count) FAILED (passed $($script:Passed))"
    exit 1
}
Write-Host "all passed ($($script:Passed))"
exit 0
