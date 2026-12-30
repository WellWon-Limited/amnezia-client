# End-to-end test of the Windows silent self-update on a CI runner (tribe-windows.yml), never on a person's PC:
# it adds test certificates to the machine's trusted roots, edits hosts and replaces the installed service.
#
# What is real: the app half (avpn_selfupdate_win.cpp in a small test client, win-update-e2e/), the service half
# (tribe_update_win.cpp inside the real Tribe-service, running as LocalSystem), its pipe, Task Scheduler, the
# runner and the installer that was just built. What differs from a release: the service under test is the same
# source rebuilt with a throw-away config key and version 5.1.100.1 (so that the built installer is "newer"),
# the site and /v1/config are local (win-update-e2e/server.py), and the installer is signed by a test
# certificate with our company's name instead of the Certum one.
# windows-installer-smoke.ps1 covers what is not repeated here: refusal by hash, a failed restore and its retry.
#
# Windows PowerShell 5.1. ASCII only (5.1 reads a file without a BOM in the ANSI code page).
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$QtPrefix,
    [string]$BuildDir = 'deploy\build'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$work = Join-Path $env:RUNNER_TEMP 'update-e2e'
$site = Join-Path $work 'site\dl'
$installDir = Join-Path $env:ProgramFiles 'TribeVPN'
$appExe = Join-Path $installDir 'AmneziaVPN.exe'
$svcExe = Join-Path $installDir 'Tribe-service.exe'
$stageRoot = Join-Path $env:SystemRoot 'System32\config\systemprofile\AppData\Local\TribeVPN\update'
$relaunchDir = Join-Path $env:ProgramData 'tribe-update-e2e'
$relaunched = Join-Path $relaunchDir 'relaunched.txt'
$tunnel = 'AmneziaWGTunnel$TribeVPN'
$hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$policyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$oldVersion = '5.1.100'
$failures = New-Object System.Collections.Generic.List[string]
New-Item -ItemType Directory -Force -Path $site, $relaunchDir | Out-Null
& icacls.exe $relaunchDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null

function Step($Text) { Write-Host "`n=== $Text" }
function Check($Ok, $Text) { if ($Ok) { Write-Host "OK   $Text" } else { Write-Host "FAIL $Text"; $failures.Add($Text) } }
function Marketing($V) { if (-not $V) { return '' }; $p = ([string]$V) -split '\.'; return ($p[0..2] -join '.') }
function InstalledVersion { if (Test-Path $appExe) { return Marketing (Get-Item $appExe).VersionInfo.FileVersion }; return '' }
function ServiceState { $s = Get-Service -Name 'Tribe-service' -ErrorAction SilentlyContinue; if ($s) { return [string]$s.Status }; return 'none' }
function RunnerTask { return [bool](Get-ScheduledTask -TaskPath '\TribeVPN\' -TaskName 'Update' -ErrorAction SilentlyContinue) }
function StageText($Name) { $f = Join-Path $stageRoot $Name; if (Test-Path -LiteralPath $f) { return ([string](Get-Content -LiteralPath $f -Raw)).Trim() }; return '' }
function Native([string]$What) { if ($LASTEXITCODE -ne 0) { throw "$What failed ($LASTEXITCODE)" } }

function RunTool($Exe, [string[]]$ArgList, [int]$TimeoutSec = 900) {
    $out = Join-Path $work ('tool-{0}.log' -f [guid]::NewGuid())
    $p = Start-Process -FilePath $Exe -ArgumentList $ArgList -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError "$out.err"
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { $p.Kill(); return 'timeout' }
    return $p.ExitCode
}

# Signs a copy of $From as site file $Name with $Cert ($null = unsigned) and offers it as version $Version.
function Offer($From, $Name, $Cert, $Version, [switch]$Recalled, [switch]$Silent) {
    $file = Join-Path $site $Name
    Copy-Item -LiteralPath $From -Destination $file -Force
    if ($Cert) {
        $s = Set-AuthenticodeSignature -FilePath $file -Certificate $Cert -HashAlgorithm SHA256
        if ($s.Status -ne 'Valid') { throw "signing $Name -> $($s.Status) $($s.StatusMessage)" }
    }
    $sha = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    @{ version = $Version; url = "https://tribevpn.com/dl/$Name"; sha256 = $sha; recalled = [bool]$Recalled; silent = [bool]$Silent } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $work 'offer.json') -Encoding ASCII
}

# The test client runs from the install folder as this session's user, like the app. Returns its outcome line.
function RunClient([string]$How, [string[]]$More = @()) {
    $out = Join-Path $work 'outcome.txt'
    Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $relaunched -Force -ErrorAction SilentlyContinue
    $log = Join-Path $work 'client.log'
    $env:QT_FORCE_STDERR_LOGGING = '1'
    $p = Start-Process -FilePath $appExe -ArgumentList (@('http://127.0.0.1:18480/v1/config', "`"$out`"", $How) + $More) -PassThru -NoNewWindow `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    $null = $p.Handle
    if (-not $p.WaitForExit(600 * 1000)) { $p.Kill() }
    Get-Content -LiteralPath "$log.err" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  client: $_" }
    $line = ''
    if (Test-Path -LiteralPath $out) { $line = ([string](Get-Content -LiteralPath $out -Raw)).Trim() }
    Write-Host "  outcome: $line"
    return $line
}

function WaitResult([int]$Seconds = 1500) {
    $status = ''
    for ($i = 0; $i -lt $Seconds; $i += 5) {
        Start-Sleep -Seconds 5
        $status = (StageText 'result.txt') -split '\s+' | Select-Object -First 1
        if ($status -and $status -ne 'installing') { break }
    }
    for ($i = 0; $i -lt 60 -and (RunnerTask); $i += 5) { Start-Sleep -Seconds 5 }   # the relaunch, the cleanup
    Write-Host "  result: $(StageText 'result.txt')"
    Write-Host (StageText 'runner.log')
    return $status
}

function CheckUntouched($Label) {
    Start-Sleep -Seconds 3   # the client's last word ("forget it") may still be on its way
    Check ((InstalledVersion) -eq $oldVersion) "${Label}: the installed version is still $oldVersion ($(InstalledVersion))"
    Check ((ServiceState) -eq 'Running') "${Label}: the service runs"
    Check (-not (RunnerTask)) "${Label}: no update task is left"
    Check (-not (Test-Path -LiteralPath (Join-Path $stageRoot 'TribeVPN-Setup.exe'))) "${Label}: the staged file is gone"
}

$server = $null
$sources = @()
try {
    Step 'Test keys, certificates and site'
    & python -m pip install --quiet cryptography; Native 'pip install cryptography'
    $e2e = Join-Path $PSScriptRoot 'win-update-e2e'
    $pub = [string](& python (Join-Path $e2e 'server.py') keys $work); Native 'server.py keys'
    if ($pub -notmatch '^[0-9a-f]{64}$') { throw "unexpected public key '$pub'" }
    Import-Certificate -FilePath (Join-Path $work 'root.cer') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    $ours = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Wellwon Limited, O=Wellwon Limited, L=Hong Kong, C=HK' -CertStoreLocation Cert:\LocalMachine\My
    $other = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Some Other Company, O=Some Other Company, C=HK' -CertStoreLocation Cert:\LocalMachine\My
    foreach ($c in @($ours, $other)) {
        $cer = Join-Path $work "$($c.Thumbprint).cer"
        Export-Certificate -Cert $c -FilePath $cer | Out-Null
        Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null   # both are "valid" to the system
    }
    foreach ($web in @('W3SVC')) { Stop-Service -Name $web -Force -ErrorAction SilentlyContinue }
    Add-Content -LiteralPath $hosts -Value "`r`n127.0.0.1 tribevpn.com # tribe update e2e" -Encoding Ascii
    & ipconfig.exe /flushdns | Out-Null
    $server = Start-Process -FilePath (Get-Command python).Source -ArgumentList @("`"$(Join-Path $e2e 'server.py')`"", 'serve', "`"$work`"") -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $work 'server.log') -RedirectStandardError (Join-Path $work 'server.err')

    Step 'The service under test: the same source, a test config key, version 5.1.100.1'
    $builtService = (Get-ChildItem -Path $BuildDir -Recurse -Filter 'Tribe-service.exe' | Where-Object { $_.FullName -notmatch '_CPack_Packages' } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
    $versionHeader = Join-Path $BuildDir 'service\server\version.h'
    $keyHeader = Join-Path $repo 'client\core\serviceEngine\ConfigPubKey.h'
    foreach ($f in @($builtService, $versionHeader, $keyHeader)) {
        $copy = Join-Path $work (Split-Path -Leaf $f); Copy-Item -LiteralPath $f -Destination $copy -Force
        $sources += @{ From = $copy; To = (Resolve-Path -LiteralPath $f).Path }
    }
    $text = [System.IO.File]::ReadAllText($sources[1].To)
    [System.IO.File]::WriteAllText($sources[1].To, ($text -replace '#define APP_VERSION "[^"]*"', '#define APP_VERSION "5.1.100.1"'))
    $text = [System.IO.File]::ReadAllText($sources[2].To)
    $patched = $text -replace '(kConfigProdPubKeyHex\[\] = ")[0-9a-f]{64}', ('${1}' + $pub)
    if ($patched -eq $text) { throw 'the config key was not found in ConfigPubKey.h' }
    [System.IO.File]::WriteAllText($sources[2].To, $patched)
    & cmake --build $BuildDir --config Release --target Tribe-service '--' /m; Native 'the test service build'
    $testService = Join-Path $work 'Tribe-service-test.exe'
    Copy-Item -LiteralPath $sources[0].To -Destination $testService -Force
    if ((Get-FileHash $testService).Hash -eq (Get-FileHash $sources[0].From).Hash) { throw 'the test service was not rebuilt' }

    Step 'The test client (the app half)'
    $clientBuild = Join-Path $work 'client-build'
    & cmake -S $e2e -B $clientBuild "-DCMAKE_PREFIX_PATH=$QtPrefix"; Native 'configure the test client'
    & cmake --build $clientBuild --config Release; Native 'build the test client'
    $testClient = (Get-ChildItem -Path $clientBuild -Recurse -Filter 'AmneziaVPN.exe' | Select-Object -First 1).FullName

    Step 'Installation: the built installer, then the test service and client in it'
    $realVersion = ''
    Check ((RunTool $Installer @('install', '--accept-licenses', '--accept-messages', '--confirm-command')) -eq 0) 'the built installer installs'
    Start-Sleep -Seconds 5
    Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue | Stop-Process -Force
    $realVersion = InstalledVersion
    $realService = (Get-FileHash -LiteralPath $svcExe).Hash
    Check ($realVersion -and ([version]$realVersion) -gt ([version]$oldVersion)) "the build under test is $realVersion"
    Stop-Service -Name 'Tribe-service' -Force
    Start-Sleep -Seconds 2
    Copy-Item -LiteralPath $testService -Destination $svcExe -Force
    Copy-Item -LiteralPath $testClient -Destination $appExe -Force
    $listFile = Join-Path $installDir 'tribe-files.txt'
    Check (Test-Path -LiteralPath $listFile) 'the installation carries the list of its files'
    $swapped = 'AmneziaVPN.exe', 'Tribe-service.exe'   # the two files this test put there itself
    $list = @(Get-Content -LiteralPath $listFile | ForEach-Object {
        $size, $path = $_ -split ' ', 2
        if ($swapped -contains $path) { "$((Get-Item -LiteralPath (Join-Path $installDir $path)).Length) $path" } else { $_ }
    })
    Set-Content -LiteralPath $listFile -Value $list -Encoding ASCII
    Start-Service -Name 'Tribe-service'
    Start-Sleep -Seconds 3
    Check ((InstalledVersion) -eq $oldVersion -and (ServiceState) -eq 'Running') "the installation is $oldVersion with its service running"

    Step 'The pipe: nobody but the service can serve it or add an instance, and only the app is listened to'
    Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Text; using Microsoft.Win32.SafeHandles;
public static class RawPipe {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateNamedPipeW(string n, uint o, uint m, uint i, uint ob, uint ib, uint d, IntPtr sa);
    const string Name = @"\\.\pipe\TribeUpdateV1";
    public static int ServeError() { using (var h = CreateNamedPipeW(Name, 3, 0, 255, 4096, 4096, 0, IntPtr.Zero)) return h.IsInvalid ? Marshal.GetLastWin32Error() : 0; }
    public static string Ask(string json) {
        var h = CreateFileW(Name, 0x80000000u | 0x0002u, 0, IntPtr.Zero, 3, 0x00100000u | 0x00020000u, IntPtr.Zero);
        if (h.IsInvalid) return "open error " + Marshal.GetLastWin32Error();
        using (var fs = new FileStream(h, FileAccess.ReadWrite, 1, false)) {
            var b = Encoding.UTF8.GetBytes(json);
            var len = new byte[] { (byte)(b.Length >> 24), (byte)(b.Length >> 16), (byte)(b.Length >> 8), (byte)b.Length };
            fs.Write(len, 0, 4); fs.Write(b, 0, b.Length); fs.Flush();
            var head = new byte[4]; int got = 0;
            while (got < 4) { int n = fs.Read(head, got, 4 - got); if (n <= 0) return "closed"; got += n; }
            int size = (head[0] << 24) | (head[1] << 16) | (head[2] << 8) | head[3];
            var body = new byte[size]; got = 0;
            while (got < size) { int n = fs.Read(body, got, size - got); if (n <= 0) return "closed"; got += n; }
            return Encoding.UTF8.GetString(body);
        }
    }
}
'@
    Check ([RawPipe]::ServeError() -eq 5) 'another process cannot add an instance of the pipe'
    $id = [guid]::NewGuid().ToString('N')
    $answer = [RawPipe]::Ask('{"op":"status","id":""}')
    Check ($answer -match '"code":0') "a status question is answered ($answer)"
    $answer = [RawPipe]::Ask('{"op":"stage","id":"' + $id + '","path":"C:\\\\Windows\\\\System32\\\\cmd.exe","body":"e30=","sig":"c2ln"}')
    Check ($answer -match '"code":8') "a stage request from a process that is not our app is refused ($answer)"

    Step 'A server that says nothing about the silent update (production before the switch)'
    Offer $Installer 'TribeVPN-silent.exe' $ours $realVersion -Silent
    $r = RunClient 'background'
    Check ($r -eq 'no-offer 1') "server silent: a newer version is recommended, nothing is started ($r)"
    $asked = @(Get-Content -LiteralPath (Join-Path $work 'server.err') | Where-Object { $_ -match 'TribeVPN-silent|windows_update_nonce' }).Count
    Check ($asked -eq 0) "server silent: nothing is downloaded and no challenge is asked ($asked requests)"
    CheckUntouched 'server silent'

    Step 'An app that checks nothing itself: every refusal is the service''s own'
    $asUser = Join-Path $relaunchDir 'raw.exe'
    Offer $Installer 'TribeVPN-good.exe' $ours $realVersion
    Copy-Item -LiteralPath (Join-Path $site 'TribeVPN-good.exe') -Destination $asUser -Force
    $r = RunClient 'raw' @("`"$asUser`"")
    Check ($r -eq 'raw stage=11 commit=9') "raw: an ordinary signed config does not commit, only the answer to the challenge does ($r)"
    CheckUntouched 'raw, no challenge answered'
    $r = RunClient 'raw' @("`"$asUser`"", 'badsig')
    Check ($r -eq 'raw stage=2') "raw: a config with a wrong signature is refused ($r)"
    [System.IO.File]::AppendAllText($asUser, 'x')
    $r = RunClient 'raw' @("`"$asUser`"")
    Check ($r -eq 'raw stage=3') "raw: another file than the signed config names is refused ($r)"
    Offer $Installer 'TribeVPN-good.exe' $ours '5.1.99'
    Copy-Item -LiteralPath (Join-Path $site 'TribeVPN-good.exe') -Destination $asUser -Force
    $r = RunClient 'raw' @("`"$asUser`"")
    Check ($r -eq 'raw stage=4') "raw: an older version is refused ($r)"
    CheckUntouched 'raw'

    Step 'An installer without a signature, though its hash is in the signed config'
    Offer $Installer 'TribeVPN-unsigned.exe' $null $realVersion
    $r = RunClient 'asked'
    Check ($r -eq 'failed 12') "unsigned: refused ($r)"
    CheckUntouched 'unsigned'

    Step 'An installer signed by another company'
    Offer $Installer 'TribeVPN-other.exe' $other $realVersion
    $r = RunClient 'asked'
    Check ($r -eq 'failed 12') "another publisher: refused ($r)"
    CheckUntouched 'another publisher'

    Step 'Recalled during the download'
    Offer $Installer 'TribeVPN-good.exe' $ours $realVersion -Recalled
    $r = RunClient 'asked'
    Check ($r -eq 'failed 1') "recalled: the server's answer of the moment stops it ($r)"
    CheckUntouched 'recalled'

    Step 'A tunnel is up and nobody asked'
    $fake = Join-Path $work 'faketunnel.exe'
    Add-Type -OutputAssembly $fake -OutputType ConsoleApplication -ReferencedAssemblies System.ServiceProcess -TypeDefinition @'
using System.ServiceProcess;
public class FakeTunnel : ServiceBase {
    public FakeTunnel() { ServiceName = "AmneziaWGTunnel$TribeVPN"; }
    public static void Main() { ServiceBase.Run(new FakeTunnel()); }
}
'@
    New-Service -Name $tunnel -BinaryPathName "`"$fake`"" -StartupType Manual | Out-Null
    Start-Service -Name $tunnel
    Offer $Installer 'TribeVPN-good.exe' $ours $realVersion
    $r = RunClient 'background'
    Check ($r -eq 'failed 13 deferred') "tunnel up, background: put off, not refused ($r)"
    CheckUntouched 'tunnel up, background'
    Check ((Get-Service -Name $tunnel).Status -eq 'Running') 'tunnel up, background: the tunnel is not touched'

    Step 'The PC forbids PowerShell scripts by policy: the runner cannot start'
    New-Item -Path $policyKey -Force | Out-Null
    Set-ItemProperty -Path $policyKey -Name EnableScripts -Value 0 -Type DWord
    $r = RunClient 'asked'
    Remove-ItemProperty -Path $policyKey -Name EnableScripts
    Check ($r -eq 'failed 6') "scripts forbidden: the app is told and stays open ($r)"
    CheckUntouched 'scripts forbidden'
    Check ((StageText 'stage.json') -eq '') 'scripts forbidden: no committed record is left'

    Step 'A broken update (signed by us, does not install): rolled back'
    $broken = Join-Path $work 'broken.exe'
    Add-Type -OutputAssembly $broken -OutputType ConsoleApplication -TypeDefinition @'
public class Broken { public static int Main() {
    foreach (var name in new[] { "maintenancetool.exe", "Qt6Core.dll", "tunnel.dll" })
        try { System.IO.File.Delete(System.IO.Path.Combine(System.Environment.GetEnvironmentVariable("ProgramFiles"), "TribeVPN", name)); } catch { }
    System.IO.File.WriteAllText(System.IO.Path.Combine(System.Environment.GetEnvironmentVariable("ProgramData"), "tribe-update-e2e", "temp.txt"), System.Environment.GetEnvironmentVariable("TEMP"));
    return 7; } }
'@
    $before = @(Get-ChildItem -LiteralPath $installDir -Recurse -File).Count
    Offer $broken 'TribeVPN-broken.exe' $ours $realVersion
    $r = RunClient 'asked'
    Check ($r -match '^committed [0-9a-f]{32}$') "broken update: handed over ($r)"
    $s = WaitResult
    Check ($s -eq 'rolled_back') "broken update: status rolled_back ($s)"
    Check ((InstalledVersion) -eq $oldVersion -and (ServiceState) -eq 'Running') "broken update: $oldVersion is back and its service runs ($(InstalledVersion), $(ServiceState))"
    Check (@(Get-ChildItem -LiteralPath $installDir -Recurse -File).Count -eq $before) 'broken update: every file the installer deleted is back'
    Check (-not (Test-Path -LiteralPath (Join-Path $stageRoot 'previous'))) 'broken update: the kept copy goes after the health check'
    $temp = ''; if (Test-Path -LiteralPath (Join-Path $relaunchDir 'temp.txt')) { $temp = ([string](Get-Content -LiteralPath (Join-Path $relaunchDir 'temp.txt') -Raw)).Trim() }
    Check ($temp -like "$stageRoot\tmp*") "broken update: the installer's temporary folder is inside the protected directory ($temp)"
    $back = ''; if (Test-Path -LiteralPath $relaunched) { $back = ([string](Get-Content -LiteralPath $relaunched -Raw)).Trim() }
    $session = (Get-Process -Id $PID).SessionId
    Check ($back -eq "relaunched session=$session user=$env:USERNAME") "broken update: the app is started once, in the person's session, as the person ('$back', session $session)"
    $acl = (Get-Acl -LiteralPath $stageRoot)
    $who = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
    Check ($acl.AreAccessRulesProtected -and ($who -join ' ') -eq 'S-1-5-18 S-1-5-32-544') "the stage directory belongs to SYSTEM and administrators only ($($who -join ' '))"

    Step 'The runner was killed in the middle of an installation: the next request has it finished'
    $line = (StageText 'result.txt') -split '\s+'
    $copy = Join-Path $stageRoot 'previous'
    New-Item -ItemType Directory -Force -Path (Join-Path $copy 'reg') | Out-Null
    & robocopy.exe $installDir (Join-Path $copy 'files') /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
    Set-Content -LiteralPath (Join-Path $copy 'version.txt') -Value "$oldVersion.1" -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $copy 'complete') -Value $line[3] -Encoding ASCII
    foreach ($f in 'maintenancetool.exe', 'tun2socks.exe') { Remove-Item -LiteralPath (Join-Path $installDir $f) -Force }
    Set-Content -LiteralPath (Join-Path $stageRoot 'result.txt') -Value "installing $($line[1]) $($line[2]) $($line[3])" -Encoding ASCII
    Offer $Installer 'TribeVPN-good.exe' $ours $realVersion
    $r = RunClient 'asked'
    Check ($r -eq 'failed 7') "killed runner: the new request is told that an install is not finished ($r)"
    $s = WaitResult
    Check ($s -eq 'rolled_back') "killed runner: finished by the restore ($s)"
    Check ((InstalledVersion) -eq $oldVersion -and (ServiceState) -eq 'Running' -and (Test-Path -LiteralPath (Join-Path $installDir 'maintenancetool.exe')) -and (Test-Path -LiteralPath (Join-Path $installDir 'tun2socks.exe'))) 'killed runner: the previous installation is complete and its service runs'
    Check (-not (RunnerTask)) 'killed runner: no update task is left'

    Step 'The service died between its commit and the start of the runner'
    # Its files as such a commit leaves them, then the process is killed: the service manager starts the next one.
    Remove-Item -LiteralPath (Join-Path $stageRoot 'result.txt'), (Join-Path $stageRoot 'installing'), (Join-Path $stageRoot 'started') -Force -ErrorAction SilentlyContinue
    Set-Content -LiteralPath (Join-Path $stageRoot 'go') -Value $line[3] -Encoding ASCII
    Check ((StageText 'stage.json') -ne '') 'dead commit: its record is there'
    Stop-Process -Name 'Tribe-service' -Force
    Start-Sleep -Seconds 12
    Check ((ServiceState) -eq 'Running') 'dead commit: the service is back'
    $answer = [RawPipe]::Ask('{"op":"status","id":"' + $line[3] + '"}')
    Check ($answer -match '"state":"unknown"') "dead commit: the app hears that nothing was committed ($answer)"
    Check (-not (Test-Path -LiteralPath (Join-Path $stageRoot 'go')) -and (StageText 'stage.json') -eq '') 'dead commit: the permission and the record are gone'

    Step 'The good update, asked for with the tunnel up'
    if ((Get-Service -Name $tunnel -ErrorAction SilentlyContinue) -eq $null) {   # the rollback removes the tunnel service
        New-Service -Name $tunnel -BinaryPathName "`"$fake`"" -StartupType Manual | Out-Null
    }
    Start-Service -Name $tunnel
    Offer $Installer 'TribeVPN-good.exe' $ours $realVersion
    $r = RunClient 'asked'
    Check ($r -match '^committed [0-9a-f]{32}$') "update: handed over ($r)"
    $s = WaitResult
    Check ($s -eq 'ok') "update: status ok ($s)"
    Check (($r -split ' ')[1] -eq ((StageText 'result.txt') -split '\s+')[3]) 'update: the result carries the id the app knows'
    Check ((InstalledVersion) -eq $realVersion) "update: $realVersion is installed ($(InstalledVersion))"
    Check ((ServiceState) -eq 'Running' -and (Get-FileHash -LiteralPath $svcExe).Hash -eq $realService) 'update: the new service is installed and runs'
    $gui = @(Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue)
    Check ($gui.Count -eq 1 -and $gui[0].SessionId -eq $session) "update: the new app runs once, in the person's session ($(@($gui | ForEach-Object { $_.SessionId }) -join ' '))"
    Check (-not (RunnerTask)) 'update: the task is gone'
    Check (Test-Path -LiteralPath (Join-Path $stageRoot 'previous\complete')) 'update: the copy of the previous version waits for the new app'
    $gui | Stop-Process -Force -ErrorAction SilentlyContinue
    # The real new app over the real new service. Its hand-off record is written here: the update above was asked by
    # the test client, which has settings of its own.
    $settings = 'HKCU:\Software\AVPN.ORG\AVPN\AvpnWinUpdate'
    New-Item -Path $settings -Force | Out-Null
    Set-ItemProperty -Path $settings -Name pendingId -Value ($r -split ' ')[1]
    Set-ItemProperty -Path $settings -Name pendingTarget -Value $realVersion
    Set-ItemProperty -Path $settings -Name pendingAt -Value ([string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    Start-Process -FilePath $appExe
    for ($i = 0; $i -lt 90 -and (Test-Path -LiteralPath (Join-Path $stageRoot 'previous')); $i += 3) { Start-Sleep -Seconds 3 }
    Check (-not (Test-Path -LiteralPath (Join-Path $stageRoot 'previous'))) 'update: the new app started and asked, the copy is gone'
    Start-Sleep -Seconds 3
    Check (@(Get-Item -Path $settings -ErrorAction SilentlyContinue | ForEach-Object { $_.Property }) -notcontains 'pendingId') 'update: the app has settled its record'
    Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    Step 'Uninstall'
    Check ((RunTool (Join-Path $installDir 'maintenancetool.exe') @('purge', '--default-answer', '--confirm-command')) -eq 0) 'the updated version uninstalls'
    Start-Sleep -Seconds 5
    Check ((ServiceState) -eq 'none') 'the service is gone'
} catch {
    Write-Host "ERROR $($_ | Out-String)"
    Write-Host $_.ScriptStackTrace
    $failures.Add("the test itself failed: $($_.Exception.Message)")
    Write-Host "--- stage directory"; Get-ChildItem -LiteralPath $stageRoot -Force -ErrorAction SilentlyContinue | Out-Host
    Write-Host (StageText 'runner.log')
} finally {
    # Whatever follows in the workflow must meet the runner as it was.
    if ($server -and -not $server.HasExited) { $server | Stop-Process -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath (Join-Path $work 'server.err')) { Get-Content -LiteralPath (Join-Path $work 'server.err') -Tail 40 | Out-Host }
    $kept = @(Get-Content -LiteralPath $hosts | Where-Object { $_ -notmatch 'tribe update e2e' })
    Set-Content -LiteralPath $hosts -Value $kept -Encoding Ascii
    & ipconfig.exe /flushdns | Out-Null
    foreach ($s in $sources) { Copy-Item -LiteralPath $s.From -Destination $s.To -Force }
    & sc.exe stop $tunnel | Out-Null
    & sc.exe delete $tunnel | Out-Null
    foreach ($store in @('Root', 'My')) {
        Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_.Subject -match 'Some Other Company|Tribe update test root' -or ($_.Subject -match 'CN=Wellwon Limited' -and $_.Issuer -eq $_.Subject) } |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $policyKey) { Remove-ItemProperty -Path $policyKey -Name EnableScripts -ErrorAction SilentlyContinue }
}

Step 'Verdict'
if ($failures.Count -gt 0) {
    Write-Host "$($failures.Count) checks failed"
    $failures | ForEach-Object { Write-Host " - $_" }
    exit 1
}
Write-Host 'The silent update works end to end'
exit 0
