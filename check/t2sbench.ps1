# Ends the Xray tunnel program many times under load; the old way crashes Windows, the new one must not.
$ErrorActionPreference = 'Stop'; $r = 'WellWon-Limited/amnezia-client'; $w = 'C:\t2s'; New-Item -ItemType Directory -Force $w | Out-Null
foreach ($i in 1..5) { gh release download walk-159 -R $r -D $w --clobber -p 't2s*.exe' -p 'wintun.dll'; if ($?) { break }; Start-Sleep 5 }
$exe = if ($env:CASE -like 'old*') { 't2s-old.exe' } else { 't2s-new.exe' }; $mode = if ($env:CASE -like 'old*') { 'kill' } else { 'eof' }
netsh advfirewall set allprofiles state off | Out-Null
$log = "$w\bench.txt"; $p = Start-Process "$w\t2sbench.exe" -ArgumentList "$w\$exe", $mode, '400', $log -NoNewWindow -PassThru
$rel = gh release view walk-159 -R $r --json databaseId -q .databaseId
while (-not $p.HasExited) { Start-Sleep 30
  if (Test-Path $log) { Copy-Item $log "$w\send.txt" -Force; curl.exe -s -o NUL -m 20 -X POST -H "Authorization: Bearer $env:GH_TOKEN" -H 'Content-Type: text/plain' --data-binary "@$w\send.txt" "https://uploads.github.com/repos/$r/releases/$rel/assets?name=bench-$env:CASE-$env:GITHUB_RUN_ID-$([DateTime]::UtcNow.ToString('HHmmss')).txt" } }
Get-Content $log | Select-Object -Last 30
if (-not (Select-String -Path $log -Pattern 'ALL DONE' -Quiet)) { exit 1 }
