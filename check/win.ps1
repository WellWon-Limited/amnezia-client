# Release 157 on a clean hosted Windows: signatures, 157 over the public version, a real connection by the real button.
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$W = Join-Path $env:RUNNER_TEMP 'tv'; $S = Join-Path $env:RUNNER_TEMP 'shots'; New-Item -ItemType Directory -Force $W, $S | Out-Null
$script:fail = 0
function Log($t) { Write-Host ((Get-Date).ToUniversalTime().ToString('HH:mm:ss') + ' ' + $t) }
function Check($c, $t) { if ($c) { Log "PASS: $t" } else { Log "FAIL: $t"; $script:fail = 1 } }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class U {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, UIntPtr e);
}
'@
[U]::SetProcessDPIAware() | Out-Null
function Shot($n) { $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $m = New-Object System.Drawing.Bitmap 420, $b.Height; $g = [System.Drawing.Graphics]::FromImage($m); $g.CopyFromScreen(0, 0, 0, 0, $m.Size); $m.Save((Join-Path $S "$n.png")); $g.Dispose(); $m.Dispose() }
function Click($x, $y) { $p = Get-Process AmneziaVPN -EA SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Select-Object -First 1; $r = New-Object U+RECT; [U]::GetWindowRect($p.MainWindowHandle, [ref]$r) | Out-Null
  [U]::SetForegroundWindow($p.MainWindowHandle) | Out-Null; [U]::SetCursorPos($r.L + $x, $r.T + $y) | Out-Null; Start-Sleep -Milliseconds 200; [U]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 80; [U]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero) }
function Ring() { $v = (Get-ItemProperty 'HKCU:\Software\AVPN.ORG\AVPN\avpn' -EA SilentlyContinue).reliabilityLog; @($v) | Where-Object { $_ -and $_ -notmatch 'token|private|password|secret|uuid' } | ForEach-Object { ($_ -replace '(\d+\.\d+)\.\d+\.\d+', '$1.x.x') -replace ' mono_ms=\d+', '' } }
function Trace() { $t = (curl.exe -s -m 8 https://www.cloudflare.com/cdn-cgi/trace) -join "`n"; $ip = [regex]::Match($t, '(?m)^ip=(.+)$').Groups[1].Value.Trim(); $loc = [regex]::Match($t, '(?m)^loc=(.+)$').Groups[1].Value.Trim(); [pscustomobject]@{ ip = $ip; text = (($ip -replace '^(\d+\.\d+)\..*', '$1.x.x') + ' ' + $loc) } }
function Get-File($u, $o, $h) { curl.exe -fsS -m 240 -o $o $u; $a = (Get-FileHash $o -Algorithm SHA256).Hash.ToLower(); Check ($a -eq $h) "download $(Split-Path $o -Leaf) $($a.Substring(0,8))" }
$dl = 'https://tribevpn.com/dl/'
Get-File ($dl + 'TribeVPN_5.1.121.151-98a6a1e49_windows_x64.exe') "$W\old.exe" '5c0293cecc3ba102e8c20bb60fb426588ae085661ebadc2d3ee454cd80be021e'
# The unsigned CI artifacts of 158 (before the signature) or, with SIGNED=1, the published files.
New-Item -ItemType Directory -Force "$W\a", "$W\a7" | Out-Null
$ver = '5.1.128.158'
if ($env:RED157) { $ver = '5.1.127.157'; Get-File ($dl + 'TribeVPN_5.1.127.157-d4118f01a_windows_x64.exe') "$W\new.exe" '9e65bc4bb7c8a8ca3854fa26269b0fd9e6e12894ae14c46c3e6cb522178c8a00' }
elseif ($env:SIGNED) {
  # The signed files from tribevpn.com/dl: name and sha256 come from the workflow, the signature must be valid here.
  $f, $h = if ($env:LINE -eq '7') { $env:FILE7, $env:SHA7 } else { $env:FILE10, $env:SHA10 }
  Get-File ($dl + $f) "$W\new.exe" $h
  $a = Get-AuthenticodeSignature "$W\new.exe"
  Check ($a.Status -eq 'Valid' -and $a.TimeStamperCertificate) "signature $($a.Status), signer $($a.SignerCertificate.Subject), timestamp $($a.TimeStamperCertificate.Subject)"
  if ($script:fail) { exit 1 } }
elseif ($env:LINE -ne '151') { $run = if ($env:LINE -eq '7') { $env:RUN7 } else { $env:RUN10 }; $mask = if ($env:LINE -eq '7') { 'windows7_x64' } else { 'windows_x64' }
  # The artifact is the raw exe, not a zip: gh run download cannot take it.
  $art = (gh api "repos/$env:GITHUB_REPOSITORY/actions/runs/$run/artifacts" | ConvertFrom-Json).artifacts | Where-Object name -match "$mask.*\.exe" | Select-Object -First 1
  curl.exe -fsSL -m 400 -H "Authorization: Bearer $env:GH_TOKEN" -o "$W\new.exe" "https://api.github.com/repos/$env:GITHUB_REPOSITORY/actions/artifacts/$($art.id)/zip"
  $h = (Get-FileHash "$W\new.exe" -EA SilentlyContinue).Hash; Check ($h -and "sha256:$h" -ieq $art.digest) "158 from CI run ${run}: $($art.name) $h, digest $($art.digest)"
  if ($script:fail) { exit 1 } }
$base = Trace; Log "direct exit $($base.text)"
# Both versions through the installer's own windows, Enter on each of them: 151 on the clean machine, 157 over the running 151.
$exe = Join-Path $env:ProgramFiles 'TribeVPN\AmneziaVPN.exe'
function Full($n) { $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $m = New-Object System.Drawing.Bitmap $b.Width, $b.Height; $g = [System.Drawing.Graphics]::FromImage($m); $g.CopyFromScreen(0, 0, 0, 0, $m.Size); $m.Save((Join-Path $S "$n.png")); $g.Dispose(); $m.Dispose() }
function Crashes($from, $what) { $e = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000, 1001, 1026; StartTime = $from } -EA SilentlyContinue | Where-Object Message -match 'Tribe|AmneziaVPN')
  foreach ($x in $e) { Log "  event $($x.Id) $($x.TimeCreated.ToUniversalTime().ToString('HH:mm:ss')) $(($x.Message -replace '\s+', ' ').Substring(0, [Math]::Min(900, ($x.Message -replace '\s+', ' ').Length)))" }
  Check ($e.Count -eq 0) "no crashes: $what" }
function Install($f, $ver) { $t0 = Get-Date; Start-Process "$W\$f.exe"; $ok = $false; $sh = New-Object -ComObject WScript.Shell
  foreach ($i in 1..60) { Start-Sleep 2; $v = (Get-Item $exe -EA SilentlyContinue).VersionInfo.FileVersion
    if ($v -eq $ver -and (Get-Service Tribe-service -EA SilentlyContinue).Status -eq 'Running' -and -not (Get-Process $f, 'TribeVPN-installer' -EA SilentlyContinue)) { $ok = $true; break }
    $q = Get-Process 'TribeVPN-installer', $f -EA SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Select-Object -First 1; if ($i -in 3, 8, 20) { Full "i-$f-$i" }
    if ($q) { $sh.AppActivate($q.Id) | Out-Null; Start-Sleep -Milliseconds 300; [System.Windows.Forms.SendKeys]::SendWait($(if ($q.ProcessName -eq $f -and $f -eq 'new' -and $env:LINE -eq '7') { 'y' } else { '{ENTER}' })) } }
  if (-not $ok) { Full "i-$f-end" }
  $script:inst = $ok; Check $ok "$ver installed through its windows, service running, $($i * 2)s"
  foreach ($i in 1..12) { $w1 = Get-Process AmneziaVPN -EA SilentlyContinue | Where-Object MainWindowHandle -ne 0; if ($w1) { break }; Start-Sleep 1 }
  Start-Sleep 6; $w1 = Get-Process AmneziaVPN -EA SilentlyContinue | Where-Object MainWindowHandle -ne 0
  Check $w1 "$ver the window opened by the installer is there: pid=$($w1.Id)"; Full "0-after-$f"; Crashes $t0 "$ver after its installer"
  if (-not $w1) { $t1 = Get-Date; Start-Process $exe; Start-Sleep 12; $w1 = Get-Process AmneziaVPN -EA SilentlyContinue | Where-Object MainWindowHandle -ne 0; Check $w1 "$ver opened by hand: pid=$($w1.Id)"; Full "0-hand-$f"; Crashes $t1 "$ver opened by hand" } }
Install 'old' '5.1.121.151'
if ($env:LINE -eq '151') { $script:inst = $true } else { Install 'new' $ver }
if (-not $script:inst) { Log 'RESULT FAIL=1'; exit 1 }
# The start crash of 157 itself: a second copy knocks while the first one is starting.
$gaps = if ($env:LINE -eq '151') { @() } else { 0, 150, 400, 800, 1500, 2500 }
foreach ($gap in $gaps) { Get-Process AmneziaVPN -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 2; $t2 = Get-Date
  Start-Process $exe; Start-Sleep -Milliseconds $gap; Start-Process $exe; Start-Sleep 9
  $w2 = @(Get-Process AmneziaVPN -EA SilentlyContinue | Where-Object MainWindowHandle -ne 0); Check ($w2.Count -ge 1) "two launches $gap ms apart: windows=$($w2.Count)"
  Crashes $t2 "two launches $gap ms apart" }
Full '0-two-launches'
if ($env:RED157) { Log "RESULT FAIL=$script:fail"; exit $script:fail }
$cdb = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe' -EA SilentlyContinue | Select-Object -First 1
Log "cdb: $($cdb.FullName)"
Get-ChildItem "$env:LOCALAPPDATA\CrashDumps" -EA SilentlyContinue | ForEach-Object { Log "dump $($_.Name) $($_.Length)"
  if ($cdb) { & $cdb.FullName -z $_.FullName -y 'srv*C:\sym*https://msdl.microsoft.com/download/symbols' -c '.lines -d; .ecxr; r; u @rip-40 @rip+20; kn 60; ~*kn 14; lm; q' 2>&1 | Where-Object { $_ -notmatch 'https?://|token|private' } | Select-Object -First 420 | ForEach-Object { Write-Host "DBG $_" } } }
if ($env:STACK_ONLY) { Log "RESULT FAIL=$script:fail"; exit 0 }
function Svc($when) { $x = $null; foreach ($i in 1..30) { $x = Get-Service Tribe-service -EA SilentlyContinue; if ($x.Status -eq 'Running') { break }; Start-Sleep 1 }
  Check ($x.Status -eq 'Running') "service runs ${when}: status=$($x.Status) start=$($x.StartType) after ${i}s" }
Svc 'after the install'; sc.exe qc Tribe-service | ForEach-Object { Log "  $_" }; sc.exe queryex Tribe-service | ForEach-Object { Log "  $_" }
Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager' } -MaxEvents 400 -EA SilentlyContinue | Where-Object Message -match 'Tribe' | Select-Object -First 8 | ForEach-Object { Log "  $($_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss')) $($_.Id) $($_.Message -replace '\s+', ' ')" }
$exe = Join-Path $env:ProgramFiles 'TribeVPN\AmneziaVPN.exe'; Log "app version $((Get-Item $exe).VersionInfo.FileVersion)"
if (-not (Get-Process AmneziaVPN -EA SilentlyContinue)) { Start-Process $exe }; Start-Sleep 15; Shot '1-first'
foreach ($i in 1..3) { Click 190 667; Start-Sleep 3; Shot "2-next$i" }
Start-Sleep 5; Shot '3-home'; Svc 'with the app open'
$n0 = @(Ring).Count; $res = $null
foreach ($y in 340, 380, 300, 420) { Click 190 $y; Start-Sleep 2; Shot "4-tap$y"; if (@(Ring | Where-Object { $_ -match 'orb_tap|attempt_start|attempt_begin' }).Count) { Log "the button is at y=$y"; break } }
foreach ($k in 1..50) { $res = Ring | Where-Object { $_ -match 'attempt_result ' } | Select-Object -Last 1; if ($res) { break }; Start-Sleep 1 }
Start-Sleep 2; Shot '5-connected'; foreach ($k in 1..8) { Log ("  first requests: " + (curl.exe -s -o NUL -m 6 -w 'code=%{http_code} dns=%{time_namelookup} tcp=%{time_connect} tls=%{time_appconnect} all=%{time_total} err=%{errormsg}' https://www.cloudflare.com/cdn-cgi/trace)); Start-Sleep -Milliseconds 500 }
foreach ($k in 1..3) { $t = Trace; if ($t.ip) { break }; Start-Sleep 2 }; Log "verdict: $res"; Check ($res -match 'result=connected') 'the app says connected'
Check ($t.ip -and $t.ip -ne $base.ip) "exit through the VPN: $($t.text)"
foreach ($u in 'https://www.google.com/generate_204', 'https://www.youtube.com/', 'https://github.com/', 'https://ya.ru/') { $c = curl.exe -s -o NUL -m 12 -w '%{http_code} %{time_total}s' $u; Check ($c -match '^[23]') "$u $c" }
Get-NetAdapter | Where-Object InterfaceDescription -match 'WireGuard|Wintun|Tribe|Amnezia' | ForEach-Object { Log "adapter $($_.Name) $($_.Status)" }
if ($y) { Click 190 $y }; Start-Sleep 8; Shot '6-stopped'; $t = Trace; Check ($t.ip -eq $base.ip) "direct exit back after stop: $($t.text)"
Log 'journal:'; Ring | Select-Object -Last 40 | ForEach-Object { Write-Host "   $($_.Substring(0, [Math]::Min(210, $_.Length)))" }
Log "RESULT FAIL=$script:fail"; exit $script:fail
