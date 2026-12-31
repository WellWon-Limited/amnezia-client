# Every two seconds a small asset with the service's last lines: the last one received is the last moment the machine lived.
$t0 = Get-Date; $n = 0; $rel = (Get-Content C:\walkboot\env.json -Raw -EA SilentlyContinue | ConvertFrom-Json).release
while (((Get-Date) - $t0).TotalSeconds -lt 260) {
  $n++; $l = Get-ChildItem "$env:ProgramData" -Recurse -Filter '*service*.log' -EA SilentlyContinue | Where-Object FullName -match 'AVPN|Tribe' | Sort-Object LastWriteTime | Select-Object -Last 1
  $t = "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss.f'))`n" + ((Get-Content $l.FullName -Tail 25 -EA SilentlyContinue | Where-Object { $_ -notmatch 'token|password|private|uuid|"id"' } | ForEach-Object { $x = $_ -replace '(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}', '$1.x.x'; $x.Substring(0, [Math]::Min(190, $x.Length)) }) -join "`n")
  try { Invoke-RestMethod -Method Post -Uri "https://uploads.github.com/repos/$env:GITHUB_REPOSITORY/releases/$rel/assets?name=beat-$env:TAG-$('{0:000}' -f $n).txt" -Headers @{ Authorization = "Bearer $env:GH_TOKEN" } -ContentType 'text/plain' -Body ([Text.Encoding]::UTF8.GetBytes($t)) -TimeoutSec 4 | Out-Null } catch {}
  Start-Sleep -Milliseconds 1200 }
