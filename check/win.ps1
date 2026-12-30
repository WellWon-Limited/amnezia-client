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
Get-File ($dl + 'TribeVPN_5.1.127.157-d4118f01a_windows_x64.exe') "$W\new.exe" '9e65bc4bb7c8a8ca3854fa26269b0fd9e6e12894ae14c46c3e6cb522178c8a00'
Get-File ($dl + 'TribeVPN_5.1.127.157-e6a14e976_windows7_x64_signed.exe') "$W\win7.exe" '8da110e7c58e71312247c501722abe7a36fced010371cd16ce1186ef928fcdb3'
foreach ($f in 'new', 'win7') { $g = Get-AuthenticodeSignature "$W\$f.exe"; Check ($g.Status -eq 'Valid' -and $g.SignerCertificate.Subject -match 'Wellwon Limited' -and $g.TimeStamperCertificate) "Windows trusts the signature of ${f}: $($g.Status), $(($g.SignerCertificate.Subject -split ',')[0])" }
$base = Trace; Log "direct exit $($base.text)"
# The old version as a person has it: installed, its service and window running.
$p = Start-Process "$W\old.exe" -ArgumentList 'install', '--accept-licenses', '--accept-messages', '--confirm-command' -PassThru -NoNewWindow -RedirectStandardOutput "$W\old.log" -RedirectStandardError "$W\old.err"; $null = $p.Handle; $done = $p.WaitForExit(300000); Check ($done -and $p.ExitCode -eq 0) "install old exit $($p.ExitCode)"
Start-Service Tribe-service; Start-Process (Join-Path $env:ProgramFiles 'TribeVPN\AmneziaVPN.exe'); Start-Sleep 8
Log "151 before: service $((Get-Service Tribe-service).Status), window $(@(Get-Process AmneziaVPN -EA SilentlyContinue).Count), version $((Get-Item (Join-Path $env:ProgramFiles 'TribeVPN\AmneziaVPN.exe')).VersionInfo.FileVersion)"
# 157 through the installer's own windows, Enter on each of them.
Start-Process "$W\new.exe"; $ok = $false; $sh = New-Object -ComObject WScript.Shell
foreach ($i in 1..60) { Start-Sleep 2
  $v = (Get-Item (Join-Path $env:ProgramFiles 'TribeVPN\AmneziaVPN.exe') -EA SilentlyContinue).VersionInfo.FileVersion
  if ($v -eq '5.1.127.157' -and (Get-Service Tribe-service -EA SilentlyContinue).Status -eq 'Running' -and (Get-Process AmneziaVPN -EA SilentlyContinue)) { $ok = $true; break }
  $q = Get-Process new -EA SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Select-Object -First 1
  if ($i -le 24) { $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $m = New-Object System.Drawing.Bitmap $b.Width, $b.Height; $g = [System.Drawing.Graphics]::FromImage($m); $g.CopyFromScreen(0, 0, 0, 0, $m.Size); $m.Save((Join-Path $S ('0-inst{0:d2}.png' -f $i))); $g.Dispose(); $m.Dispose() }
  if ($q) { $sh.AppActivate($q.Id) | Out-Null; Start-Sleep -Milliseconds 300; [System.Windows.Forms.SendKeys]::SendWait('{ENTER}') } }
Check $ok "157 installed through its windows over the running 151, service and app started by the installer, $($i * 2)s"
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
Start-Sleep 2; Shot '5-connected'; $t = Trace; Log "verdict: $res"; Check ($res -match 'result=connected') 'the app says connected'
Check ($t.ip -and $t.ip -ne $base.ip) "exit through the VPN: $($t.text)"
foreach ($u in 'https://www.google.com/generate_204', 'https://www.youtube.com/', 'https://github.com/', 'https://ya.ru/') { $c = curl.exe -s -o NUL -m 12 -w '%{http_code} %{time_total}s' $u; Check ($c -match '^[23]') "$u $c" }
Get-NetAdapter | Where-Object InterfaceDescription -match 'WireGuard|Wintun|Tribe|Amnezia' | ForEach-Object { Log "adapter $($_.Name) $($_.Status)" }
if ($y) { Click 190 $y }; Start-Sleep 8; Shot '6-stopped'; $t = Trace; Check ($t.ip -eq $base.ip) "direct exit back after stop: $($t.text)"
Log 'journal:'; Ring | Select-Object -Last 40 | ForEach-Object { Write-Host "   $($_.Substring(0, [Math]::Min(210, $_.Length)))" }
$e = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000 } -EA SilentlyContinue | Where-Object Message -match 'Tribe|AmneziaVPN'; Check (-not $e) 'no crashes in the event log'
Log "RESULT FAIL=$script:fail"; exit $script:fail
