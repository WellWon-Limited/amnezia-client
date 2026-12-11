# CI smoke of the Windows 7 installer on a Windows Server runner (tribe-windows7.yml). It drives the file people
# download - the NSIS stub - through its real unpack-and-launch path, then the service:
#   1. stub /S                -> refuses with 15 (Windows 10+ question, default No);
#   2. stub /S /ALLOWWIN10    -> unpacks IFW, runs it unattended, exit 0, the app is installed;
#   3. Tribe-service          -> registered with AUTO_START, starts, opens its IPC pipe, keeps running;
#   4. stub /S /ALLOWWIN10    -> again over the running service (an update in place), exit 0; a payload file the
#                                smoke tampered with before is the build's copy again (the files were replaced);
#   5. Tribe-service          -> starts again after the update as a new process.
# The runner is Windows Server 2022 - the Windows 10+ path of the Qt backport, not Windows 7.
param(
    [Parameter(Mandatory = $true)][string]$Stub,
    [Parameter(Mandatory = $true)][string]$Stage
)
$ErrorActionPreference = 'Stop'
$installDir = Join-Path $env:ProgramFiles 'TribeVPN'
$failures = New-Object System.Collections.Generic.List[string]
function Step($text) { Write-Host "`n=== $text" }
function Check($ok, $text) {
    if ($ok) { Write-Host "OK   $text" } else { Write-Host "FAIL $text"; $failures.Add($text) }
}

function RunStub([string[]]$argList, [int]$timeoutSec = 900) {
    Write-Host "> $Stub $($argList -join ' ')"
    $p = Start-Process -FilePath $Stub -ArgumentList $argList -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($timeoutSec * 1000)) { $p.Kill(); Write-Host 'TIMEOUT'; return 'timeout' }
    Write-Host "exit=$($p.ExitCode)"
    return $p.ExitCode
}

function ServiceState() { (Get-Service -Name 'Tribe-service' -ErrorAction SilentlyContinue).Status }

function StartServiceChecked($label) {
    $qc = (& sc.exe qc Tribe-service) -join "`n"
    Write-Host $qc
    Check ($qc -match 'START_TYPE\s+:\s+2\s+AUTO_START') "${label}: Tribe-service START_TYPE AUTO_START (sc qc)"
    & sc.exe start Tribe-service | Out-Host
    $deadline = (Get-Date).AddSeconds(30)
    while ((ServiceState) -ne 'Running' -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
    Check ((ServiceState) -eq 'Running') "${label}: Tribe-service is running (sc query)"
    $pipes = @([System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'AvpnIpcInterface' })
    Write-Host "pipes: $($pipes -join ', ')"
    Check ($pipes.Count -gt 0) "${label}: the service opened its IPC pipe AvpnIpcInterface"
    Start-Sleep -Seconds 10
    Check ((ServiceState) -eq 'Running') "${label}: Tribe-service still running 10 s later"
}

function CheckInstalled($label) {
    Start-Sleep -Seconds 20  # a delayed cleanup of an old uninstaller can still delete files after the exit
    foreach ($f in 'AmneziaVPN.exe', 'Tribe-service.exe', 'maintenancetool.exe', 'tunnel.dll', 'wintun.dll',
                   'amnezia_xray.dll', 'tun2socks.exe', 'libssl-3-x64.dll', 'libcrypto-3-x64.dll',
                   'plugins\tls\qopensslbackend.dll', 'geoip.dat', 'geosite.dat', 'tribe-xray-geo.sha256') {
        Check (Test-Path (Join-Path $installDir $f)) "${label}: installed $f"
    }
    foreach ($f in 'AmneziaVPN.exe', 'Tribe-service.exe') {
        $want = (Get-FileHash (Join-Path $Stage $f)).Hash
        $got = if (Test-Path (Join-Path $installDir $f)) { (Get-FileHash (Join-Path $installDir $f)).Hash } else { 'missing' }
        Check ($want -eq $got) "${label}: $f is the one of this build"
    }
    $bin = (Get-CimInstance Win32_Service -Filter "Name='Tribe-service'" -ErrorAction SilentlyContinue).PathName
    Check ($bin -and $bin -like "*$installDir*") "${label}: Tribe-service points into $installDir ($bin)"
}

Step 'Windows 10+ without /ALLOWWIN10: the stub refuses with its own code'
Check ((RunStub @('/S')) -eq 15) 'stub /S on Windows Server exits 15'
Check (-not (Test-Path (Join-Path $installDir 'AmneziaVPN.exe'))) 'nothing installed by the refusal'

Step 'Install through the stub (real unpack and launch of the inner installer)'
Check ((RunStub @('/S', '/ALLOWWIN10')) -eq 0) 'stub /S /ALLOWWIN10 installs, exit 0'
CheckInstalled 'after install'
StartServiceChecked 'after install'

Step 'Update in place through the stub, the service running'
# A distinguishable prior installation: one payload file no longer matches the build, and the running service has
# a known process id. A second run that replaced nothing would leave both as they are.
$tampered = 'tribe-xray-geo.sha256'
Set-Content -Path (Join-Path $installDir $tampered) -Value 'tampered by the smoke: the update must replace this file'
$pidBefore = (Get-CimInstance Win32_Service -Filter "Name='Tribe-service'").ProcessId
Write-Host "before update: $tampered tampered, Tribe-service pid $pidBefore"
Check ((RunStub @('/S', '/ALLOWWIN10')) -eq 0) 'second install over the running service, exit 0'
CheckInstalled 'after update'
$want = (Get-FileHash (Join-Path $Stage $tampered)).Hash
$got = if (Test-Path (Join-Path $installDir $tampered)) { (Get-FileHash (Join-Path $installDir $tampered)).Hash } else { 'missing' }
Check ($want -eq $got) "after update: the tampered $tampered is the build's copy again"
StartServiceChecked 'after update'
$pidAfter = (Get-CimInstance Win32_Service -Filter "Name='Tribe-service'").ProcessId
Check ($pidAfter -and $pidAfter -ne $pidBefore) "after update: Tribe-service runs as a new process (pid $pidBefore -> $pidAfter)"

Step 'Result'
if ($failures.Count -gt 0) {
    Write-Host "Failed checks: $($failures.Count)"
    $failures | ForEach-Object { Write-Host " - $_" }
    exit 1
}
Write-Host 'All installer checks passed'
exit 0
