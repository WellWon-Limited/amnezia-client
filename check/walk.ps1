# The walk on a clean hosted Windows: the public build, the real button, check/witness.py as the ordinary program beside it.
# MODE: awg | xray. VARIANT: plain | metric (the tunnel adapter gets the lowest metric, so its resolver is asked first) | noru (no RU ranges).
# H-14: which of the two makes the first name slow - or neither.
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

if ($env:CONTROL) { Start-Process pwsh -ArgumentList '-NoProfile', '-File', "$PSScriptRoot\watch.ps1", "$W\watch.log", 20 -WindowStyle Hidden | Out-Null; Start-Sleep 45; Log 'control: restart'; Restart-Computer -Force; Start-Sleep 600 }
if ($env:RUN) { # a trial build: the raw exe of a workflow run
  $art = (gh api "repos/$env:GITHUB_REPOSITORY/actions/runs/$env:RUN/artifacts" | ConvertFrom-Json).artifacts | Where-Object name -match $(if ($env:LINE -eq '7') { 'windows7.*\.exe' } else { 'windows_x64.*\.exe' }) | Select-Object -First 1
  curl.exe -fsSL -m 400 -H "Authorization: Bearer $env:GH_TOKEN" -o "$W\new.exe" "https://api.github.com/repos/$env:GITHUB_REPOSITORY/actions/artifacts/$($art.id)/zip"
  Check ((Get-Item "$W\new.exe" -EA SilentlyContinue).Length -gt 20MB) "trial build $($art.name)"
} else { Get-File "https://tribevpn.com/dl/$env:FILE10" "$W\new.exe" $env:SHA10 }; if ($script:fail) { exit 1 }
$base = Trace; Log "direct exit $($base.text)"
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

$cfg = 'HKCU:\Software\AVPN.ORG\AVPN'
New-Item -Force "$cfg\avpn" | Out-Null; Set-ItemProperty "$cfg\avpn" transportMode $env:MODE; Set-ItemProperty "$cfg\avpn" transportModeByChoice 'true'
New-Item -Force "$cfg\Conf" | Out-Null; Set-ItemProperty "$cfg\Conf" saveLogs 'true'; Set-ItemProperty "$cfg\Conf" logEnableDate (Get-Date -Format s)
if ($env:WALK_IDS) { # one lasting test device per lane, as in walk.sh: hosted machines share one hardware fingerprint, 7 new trials a day
  $lane = $(if ($env:LANE) { $env:LANE } else { "windows-$env:MODE-$env:VARIANT" }); $id = ($env:WALK_IDS | ConvertFrom-Json).$lane; $env:WALK_IDS = ''
  if ($id) { Set-ItemProperty "$cfg\Conf" installationUuid $id.uuid; Set-ItemProperty "$cfg\avpn" clientPrivKey $id.priv; Set-ItemProperty "$cfg\avpn" clientPubKey $id.pub; Log "the lane's own device: $lane" } }
if ($env:VARIANT -eq 'noru') { New-Item -Force "$cfg\AvpnBypass" | Out-Null; Set-ItemProperty "$cfg\AvpnBypass" masterOn 'false' }
Install 'new' $(if ($env:RUN) { $env:VER } else { '5.1.128.158' })
$log = "$W\witness.log"; $marks = "$W\marks"; '' | Out-Null
function Mark($n, $w) { $e = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000).ToString('0.000', [cultureinfo]::InvariantCulture); Add-Content -Encoding ascii $marks "$e $n $w"; Log "-- $n (wants $w)" }
Start-Sleep 5; foreach ($i in 1..3) { Click 190 667; Start-Sleep 3 }; Shot 'home'
if ($env:VARIANT -eq 'metric') { Start-Job { while ($true) { Get-NetIPInterface -EA SilentlyContinue | Where-Object { $_.InterfaceAlias -match 'Tribe|AVPN|tun2' -and $_.InterfaceMetric -ne 1 } | Set-NetIPInterface -InterfaceMetric 1 -EA SilentlyContinue; Start-Sleep -Milliseconds 50 } } | Out-Null }
Start-Process pwsh -ArgumentList '-NoProfile', '-File', "$PSScriptRoot\watch.ps1", "$W\watch.log", $(if ($env:VARIANT -in 'cycles', 'flip') { 760 } else { 190 }) -WindowStyle Hidden | Out-Null
Start-Sleep 6; if ($env:VARIANT -notin 'cycles', 'flip') { Start-Process pwsh -ArgumentList '-NoProfile', '-File', "$PSScriptRoot\beat.ps1", $W -WindowStyle Hidden | Out-Null }
$py = Start-Process python -ArgumentList "$PSScriptRoot\witness.py", 'run', $log -PassThru -WindowStyle Hidden
Mark '0-off' 'off'; Start-Sleep 5
$y = $null
foreach ($c in 340, 380, 300, 420) { $n = @(Ring).Count; Click 190 $c; Start-Sleep 2; if (@(Ring | Where-Object { $_ -match 'orb_tap' }).Count) { $y = $c; break } }
Log "the button is at y=$y"; Click 190 $y; Start-Sleep 6
function Results() { @(Ring | Where-Object { $_ -match 'attempt_result ' }) }
function State($n) { Log "   state $n"; Get-NetAdapter -IncludeHidden -EA SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'WireGuard|Amnezia|Wintun|tun2|Tunnel' -or $_.Name -match 'Tribe|tun2' } | ForEach-Object { Log "     adapter $($_.Name) $($_.Status)" }
  Get-Service | Where-Object Name -match 'AmneziaWGTunnel|Tribe' | ForEach-Object { Log "     service $($_.Name) $($_.Status)" }; Get-Process tun2socks, Tribe-service -EA SilentlyContinue | ForEach-Object { Log "     process $($_.Name) $($_.Id) $($_.StartTime.ToString('HH:mm:ss'))" }
  Get-NetRoute -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.DestinationPrefix -match '/0$|/1$' } | ForEach-Object { Log "     route $($_.DestinationPrefix) $($_.InterfaceAlias) $($_.NextHop) metric $($_.RouteMetric)" } }
if ($env:VARIANT -like 'hasty*') {
  # A person taps Connect, changes their mind within seconds and taps it again.
  foreach ($d in 700, 1500, 2500, 4000) { Mark "tap-off-tap-$d" 'any'; Click 190 $y; Start-Sleep -Milliseconds $d; Click 190 $y; Start-Sleep -Milliseconds 700; $last = Results | Select-Object -Last 1; Click 190 $y
    foreach ($k in 1..240) { $r = Results | Select-Object -Last 1; if ($r -and $r -ne $last -and $r -match 'result=connected') { break }; Start-Sleep -Milliseconds 250 }
    Mark "after-$d" 'on'; Log "$r"; State $d; Start-Sleep 6
    $on = @(Ring | Where-Object { $_ -match 'native_state=' }) | Select-Object -Last 1; Mark "off-$d" 'any'; if ($on -match 'native_state=[34]') { Click 190 $y }; Start-Sleep 6; State "off-$d" }
} elseif ($env:VARIANT -in 'cycles', 'flip') {
  # cycles: off with packets in flight, many times - the blue screen 0x50 (wintun) needs nothing else.
  # flip: on again about a second after off - does the new session carry data on its first path?
  # Every tap is decided by the app's own state, so a lost tap never turns the rest upside down.
  function Native() { $n = Ring | Where-Object { $_ -match 'native_state=(\d)' } | Select-Object -Last 1; if ($n -match 'native_state=(\d)') { [int]$Matches[1] } else { 1 } }
  function Until($want, $sec) { $w = [Diagnostics.Stopwatch]::StartNew(); while ((Native) -ne $want -and $w.Elapsed.TotalSeconds -lt $sec) { Start-Sleep -Milliseconds 100 }; (Native) -eq $want }
  function Gone($sec) { $w = [Diagnostics.Stopwatch]::StartNew(); while ((Get-Process tun2socks -EA SilentlyContinue) -and $w.Elapsed.TotalSeconds -lt $sec) { Start-Sleep -Milliseconds 50 }; $w.Elapsed.TotalSeconds }
  $tStart = Get-Date; $flip = $env:VARIANT -eq 'flip'
  1..4 | ForEach-Object { Start-Process pwsh -ArgumentList '-NoProfile', '-Command', "while (`$true) { curl.exe -s -m 20 -o NUL 'https://speed.cloudflare.com/__down?bytes=20000000'; Start-Sleep -Milliseconds 300 }" -WindowStyle Hidden }
  if ((Native) -ne 1) { Click 190 $y; Until 1 10 | Out-Null }
  foreach ($c in 1..18) { if (((Get-Date) - $tStart).TotalMinutes -gt 9) { break }
    $last = Results | Select-Object -Last 1; Mark "$c-connecting" 'any'; Click 190 $y; $r = $last
    foreach ($k in 1..120) { $r = Results | Select-Object -Last 1; if ($r -and $r -ne $last) { break }; Start-Sleep -Milliseconds 250 }
    $fresh = $r -and $r -ne $last -and $r -match 'result=connected'; Check $fresh "cycle $c connected $([regex]::Match("$r", 'node=\S+').Value) $([regex]::Match("$r", 'paths=\d+').Value) $([regex]::Match("$r", ' ms=\d+').Value)"
    if (-not $fresh) { State "cycle $c"; Ring | Select-Object -Last 12 | ForEach-Object { Write-Host "   $($_.Substring(0, [Math]::Min(190, $_.Length)))" } }
    Mark "$c-connected" 'on'; Start-Sleep $(if ($flip) { 2 } else { 5 })
    if ($env:KILL -and $c % 4 -eq 0) { Mark "$c-service-killed" 'any'; $n = @(Get-Process tun2socks -EA SilentlyContinue).Count; Get-Process Tribe-service -EA SilentlyContinue | Stop-Process -Force; $g = Gone 12
      Check ($n -eq 1 -and $g -lt 6) "cycle $c the service was killed, its $n tunnel program left by itself in $([int]($g * 1000)) ms"; Start-Sleep 20; State "cycle $c, 20 s after"; Log "app state $(Native)"; Mark "$c-after-kill" 'any' }
    if ((Native) -eq 4) { Mark "$c-off" 'any'; Click 190 $y; $g = Gone 12; Check ($g -lt 8) "cycle $c tun2socks gone $([int]($g * 1000)) ms after the tap"; Check (Until 1 10) "cycle $c the app says off" }
    Start-Sleep -Milliseconds $(if ($flip) { 300 } else { 3000 }) }
  Crashes $tStart 'during the cycles'; State 'the end'
} else {
foreach ($c in 1..3) {
  $last = Results | Select-Object -Last 1; Mark "$c-connecting" 'any'; Click 190 $y
  foreach ($k in 1..160) { $r = Results | Select-Object -Last 1; if ($r -and $r -ne $last) { break }; Start-Sleep -Milliseconds 250 }
  Mark "$c-connected" 'on'; if ($c -eq 1) { Log "$r"; Get-NetIPInterface -AddressFamily IPv4 | Sort-Object InterfaceMetric | ForEach-Object { Log "   $($_.InterfaceAlias) metric $($_.InterfaceMetric)" }; Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | ForEach-Object { Log "   dns $($_.InterfaceAlias) $($_.ServerAddresses -join ',')" } }
  Start-Sleep 12
  if ($c -eq 3 -and $env:KILL) { Mark '3-service-killed' 'on'; Get-Process Tribe-service -EA SilentlyContinue | Stop-Process -Force; Start-Sleep 25; Log "after the service died: $((Trace).text), app says $((Ring | Select-Object -Last 3) -join ' // ')" }
  Mark "$c-off" 'any'; Click 190 $y; Start-Sleep 5 }
}
Stop-Process $py -Force
python "$PSScriptRoot\witness.py" report $log $marks | ForEach-Object { Write-Host $_ }
Copy-Item $log, $marks $S; Ring | Select-Object -Last $(if ($env:VARIANT -like 'hasty*') { 400 } else { 25 }) | ForEach-Object { Write-Host "   $($_.Substring(0, [Math]::Min(200, $_.Length)))" }
Log '== the network, every few seconds'; Get-Content "$W\watch.log" -EA SilentlyContinue | ForEach-Object { Write-Host ($_ -replace '(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}(?!/)', '$1.x.x') }
Log '== the service'; Get-ChildItem "$env:ProgramData" -Recurse -Filter '*service*.log' -EA SilentlyContinue | Where-Object FullName -match 'AVPN|Tribe' | ForEach-Object { Get-Content $_.FullName -Tail 4000 | Where-Object { $_ -match 'metric|adapter first|route|resolver|killswitch|kill switch|xray|tun2socks|network change|error|fail' -and $_ -notmatch 'token|password|private|uuid|"id"' } | Select-Object -Last 120 | ForEach-Object { $x = $_ -replace '(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}', '$1.x.x'; Write-Host $x.Substring(0, [Math]::Min(200, $x.Length)) } }
Log "RESULT FAIL=$script:fail"; exit 0
