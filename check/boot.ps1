# Runs at the start of a hosted machine that restarted (a crash of Windows, or the watcher's own restart when the network
# stayed dead): sends what the disk kept to the draft release. No memory dump leaves the machine, only its stop code.
$w = 'C:\walkboot'; Start-Transcript "$w\boot.out" -Force | Out-Null
$e = Get-Content "$w\env.json" -Raw | ConvertFrom-Json
$o = "$w\report.txt"
"boot $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('HH:mm:ss')) now $((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))" | Set-Content $o
Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = (Get-Date).AddMinutes(-40) } -EA SilentlyContinue | Where-Object { $_.Id -in 41, 1001, 1074, 6008 -or $_.Level -le 2 } | Select-Object -First 25 | ForEach-Object { $m = "$($_.Message)" -replace '\s+', ' '; "event $($_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss')) $($_.ProviderName) $($_.Id) $($m.Substring(0, [Math]::Min(330, $m.Length)))" } | Add-Content $o
Get-ChildItem C:\Windows\Minidump, C:\Windows\MEMORY.DMP -EA SilentlyContinue | ForEach-Object { "dump $($_.Name) $($_.Length) $($_.LastWriteTimeUtc.ToString('HH:mm:ss'))" } | Add-Content $o
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' | ForEach-Object { "crashcontrol dump=$($_.CrashDumpEnabled) reboot=$($_.AutoReboot)" } | Add-Content $o
'== the watcher' | Add-Content $o; Get-Content $e.log -EA SilentlyContinue | Select-Object -Last 90 | Add-Content $o
# The stop is read here, on the machine: only the text of the analysis leaves it.
$cdb = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe', 'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe' -EA SilentlyContinue | Select-Object -First 1
"cdb: $($cdb.FullName)" | Add-Content $o
$d = Get-ChildItem C:\Windows\Minidump\*.dmp -EA SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
if ($d) { if (-not $cdb) { # the debugger's engine from Microsoft's own package feed
    New-Item -ItemType Directory -Force "$w\dbg" | Out-Null
    foreach ($i in 1..10) { curl.exe -fsSL -m 90 -o "$w\dbg\sdk.exe" 'https://go.microsoft.com/fwlink/?linkid=2272610'; if ($?) { break }; Start-Sleep 5 }
    $sig = (Get-AuthenticodeSignature "$w\dbg\sdk.exe"); "sdk installer: $($sig.Status) $($sig.SignerCertificate.Subject.Split(',')[0])" | Add-Content $o
    if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation') { Start-Process "$w\dbg\sdk.exe" -ArgumentList '/features', 'OptionId.WindowsDesktopDebuggers', '/quiet', '/norestart' -Wait }
    $cdb = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe' -EA SilentlyContinue | Select-Object -First 1; "cdb now: $($cdb.FullName)" | Add-Content $o }
  if ($cdb) { $j = Start-Job { param($c, $f) & $c -y 'srv*C:\walkboot\sym*https://msdl.microsoft.com/download/symbols' -z $f -c '!analyze -v; .echo ==STACK; kn 40; .echo ==DRV; lmvm wintun; lm n t m w*; q' 2>&1 } -ArgumentList $cdb.FullName, $d.FullName; Wait-Job $j -Timeout 300 | Out-Null; Receive-Job $j | Select-Object -Last 260 | Add-Content $o } }
$t = (Get-Content $o -Raw) -replace '(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}(?!/)', '$1.x.x'
Set-Content -Encoding utf8 "$w\send.txt" $t
foreach ($i in 1..40) { $rc = curl.exe -s -o NUL -m 25 -w '%{http_code}' -X POST -H "Authorization: Bearer $($e.token)" -H 'Content-Type: text/plain' --data-binary "@$w\send.txt" "https://uploads.github.com/repos/$($e.repo)/releases/$($e.release)/assets?name=wboot-$($e.tag)-$([DateTime]::UtcNow.ToString('HHmmss')).txt"; if ($rc -eq '201') { break }; Start-Sleep 5 }
