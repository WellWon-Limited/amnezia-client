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
$t = (Get-Content $o -Raw) -replace '(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}(?!/)', '$1.x.x'
foreach ($i in 1..40) { try { Invoke-RestMethod -Method Post -Uri "https://uploads.github.com/repos/$($e.repo)/releases/$($e.release)/assets?name=wboot-$($e.tag)-$([DateTime]::UtcNow.ToString('HHmmss')).txt" -Headers @{ Authorization = "Bearer $($e.token)" } -ContentType 'text/plain' -Body ([Text.Encoding]::UTF8.GetBytes($t)) -TimeoutSec 20 | Out-Null; break } catch { Start-Sleep 5 } }
