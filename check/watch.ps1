# Beside the walk: what the network looks like every few seconds, and an end that gives the machine its network back.
# watch.ps1 <file> <seconds>. Without it a machine that lost its network under Xray took its whole log with it (01.01.2027).
param($file, [int]$life)
New-Item -ItemType Directory -Force C:\walkboot | Out-Null; Copy-Item "$PSScriptRoot\boot.ps1" C:\walkboot\
@{ log = $file; repo = $env:GITHUB_REPOSITORY; release = (gh release view walk-159 -R $env:GITHUB_REPOSITORY --json databaseId -q .databaseId); tag = $env:TAG; token = $env:GH_TOKEN } | ConvertTo-Json | Set-Content C:\walkboot\env.json
Register-ScheduledTask -Force -TaskName walkboot -User SYSTEM -RunLevel Highest -Trigger (New-ScheduledTaskTrigger -AtStartup) -Action (New-ScheduledTaskAction -Execute (Get-Command pwsh).Source -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\walkboot\boot.ps1') -EA SilentlyContinue | Out-Null
$t0 = Get-Date; $script:n = 0
# The log leaves the machine while it still can: an asset of the draft release, overwritten.
function Send() { $a = "wlog-$env:TAG.txt"; $c = "$file.send.txt"
  (Get-Content $file -EA SilentlyContinue) -replace '(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}(?!/)', '$1.x.x' | Set-Content -Encoding utf8 "$(Split-Path $file)\$a"
  $j = Start-Job { param($f, $r) gh release upload walk-159 $f --clobber -R $r 2>&1 } -ArgumentList "$(Split-Path $file)\$a", $env:GITHUB_REPOSITORY; Wait-Job $j -Timeout 20 | Out-Null; $o = Receive-Job $j; Stop-Job $j; Remove-Job $j -Force; if ($o) { W "send: $o" } }
function W($t) { Add-Content -Encoding utf8 $file ('{0:HH:mm:ss} {1}' -f (Get-Date).ToUniversalTime(), $t) }
function Net() {
  $r = Get-NetRoute -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.DestinationPrefix -match '^(0\.0\.0\.0/[01]|128\.0\.0\.0/1|1\.0\.0\.0/8|64\.0\.0\.0/2)$' } | ForEach-Object { "$($_.DestinationPrefix)>$($_.InterfaceAlias)/$($_.RouteMetric)" }
  $m = Get-NetIPInterface -AddressFamily IPv4 -EA SilentlyContinue | Where-Object ConnectionState -eq 'Connected' | Where-Object InterfaceAlias -notmatch 'Loopback' | ForEach-Object { "$($_.InterfaceAlias)=$($_.InterfaceMetric)" }
  $d = Get-DnsClientServerAddress -AddressFamily IPv4 -EA SilentlyContinue | Where-Object ServerAddresses | ForEach-Object { "$($_.InterfaceAlias):$($_.ServerAddresses.Count)" }
  $c = curl.exe -s -o NUL -m 4 -w '%{http_code}/%{time_namelookup}/%{time_total}' https://www.google.com/generate_204
  $g = curl.exe -s -o NUL -m 4 -w '%{http_code}/%{time_total}' https://api.github.com/zen
  $p = Get-Process tun2socks, Tribe-service, AmneziaVPN -EA SilentlyContinue | ForEach-Object { "$($_.Name)#$($_.Id)" }
  $e = @((Get-ItemProperty 'HKCU:\Software\AVPN.ORG\AVPN\avpn' -EA SilentlyContinue).reliabilityLog) | Select-Object -Last 1
  W "google $c github $g | routes $($r -join ' ') | metric $($m -join ' ') | dns $($d -join ' ') | $($p -join ' ') | $("$e".Substring(0, [Math]::Min(150, "$e".Length)))" }
while (((Get-Date) - $t0).TotalSeconds -lt $life) { Net; if (++$script:n % 4 -eq 1) { Send }; Start-Sleep 2 }
W "== the end: the VPN is taken down from outside"
Stop-Process -Name AmneziaVPN -Force -EA SilentlyContinue; Stop-Service Tribe-service -Force -EA SilentlyContinue; Stop-Process -Name tun2socks, Tribe-service -Force -EA SilentlyContinue
foreach ($i in 1..4) { Start-Sleep 3; Net }; Send
W "== what is left behind"
Get-NetAdapter -IncludeHidden -EA SilentlyContinue | Where-Object Status -ne 'Not Present' | ForEach-Object { W "adapter $($_.Name) $($_.Status)" }
Get-NetRoute -AddressFamily IPv4 -EA SilentlyContinue | Group-Object InterfaceAlias | ForEach-Object { W "routes $($_.Name) $($_.Count)" }
Get-Service Wcmsvc, WlanSvc, BFE, Dhcp, Dnscache, Tribe-service -EA SilentlyContinue | ForEach-Object { W "service $($_.Name) $($_.Status)" }
netsh wfp show filters file="$file.wfp.xml" | Out-Null; $x = Get-Content "$file.wfp.xml" -Raw -EA SilentlyContinue; W "filters: all $([regex]::Matches("$x", '<filterId>').Count), ours $([regex]::Matches("$x", 'Amnezia|AVPN|Tribe|Mozilla|MozillaVPN').Count), blocks $([regex]::Matches("$x", 'FWP_ACTION_BLOCK').Count)"
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = $t0 } -EA SilentlyContinue | Select-Object -First 12 | ForEach-Object { W "event $($_.ProviderName) $($_.Id) $(("$($_.Message)" -replace '\s+', ' ').Substring(0, [Math]::Min(160, ("$($_.Message)" -replace '\s+', ' ').Length)))" }
Send
foreach ($s in 'Get-NetRoute -AddressFamily IPv4 | Where-Object RouteMetric -eq 24178 | Remove-NetRoute -Confirm:$false', 'Restart-Service BFE -Force', 'Restart-NetAdapter -Name * -EA SilentlyContinue', 'ipconfig /renew') { W "== try: $s"; Invoke-Expression $s 2>&1 | Out-Null; foreach ($i in 1..3) { Start-Sleep 4; Net }; Send }
if (-not (curl.exe -s -o NUL -m 6 -w '%{http_code}' https://api.github.com/zen).StartsWith('2')) { W '== the network is still dead: restart'; Restart-Computer -Force }
