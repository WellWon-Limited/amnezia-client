# Beside the walk: what the network looks like every few seconds, and an end that gives the machine its network back.
# watch.ps1 <file> <seconds>. Without it a machine that lost its network under Xray took its whole log with it (01.01.2027).
param($file, [int]$life)
$t0 = Get-Date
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
while (((Get-Date) - $t0).TotalSeconds -lt $life) { Net; Start-Sleep 3 }
W "== the end: the VPN is taken down from outside"
Stop-Process -Name AmneziaVPN -Force -EA SilentlyContinue; Stop-Service Tribe-service -Force -EA SilentlyContinue; Stop-Process -Name tun2socks, Tribe-service -Force -EA SilentlyContinue
foreach ($i in 1..6) { Start-Sleep 5; Net }
ipconfig /flushdns | Out-Null
