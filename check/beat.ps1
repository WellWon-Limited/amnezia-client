# Every two seconds a small asset: load, memory, routes and the service's last lines. The last one received is the last
# moment the machine lived. beat.ps1 <directory>
param($dir)
$t0 = Get-Date; $n = 0; $pc = @{}
$rel = gh release view walk-159 -R $env:GITHUB_REPOSITORY --json databaseId -q .databaseId
while (((Get-Date) - $t0).TotalSeconds -lt 280) {
  $n++; $o = "$dir\beat.txt"
  $top = Get-Process -EA SilentlyContinue | Where-Object CPU | ForEach-Object { $d = $_.CPU - [double]$pc[$_.Id]; $pc[$_.Id] = $_.CPU; [pscustomobject]@{ N = $_.Name; D = $d; M = [int]($_.WorkingSet64 / 1MB); H = $_.HandleCount } } | Sort-Object D -Descending | Select-Object -First 5 | ForEach-Object { "$($_.N) $([Math]::Round($_.D, 1))s $($_.M)MB h$($_.H)" }
  $m = Get-CimInstance Win32_PerfRawData_PerfOS_Memory -EA SilentlyContinue
  $l = Get-ChildItem "$env:ProgramData\AVPN" -Recurse -Filter '*.log' -EA SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
  $s = @(); if ($l) { $s = Get-Content $l.FullName -Tail 40 -EA SilentlyContinue | Where-Object { $_ -notmatch 'token|password|private|uuid|"id"' } | ForEach-Object { $x = $_ -replace '(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}', '$1.x.x'; $x.Substring(0, [Math]::Min(180, $x.Length)) } }
  @("$((Get-Date).ToUniversalTime().ToString('HH:mm:ss.f')) free $([int]($m.AvailableBytes / 1MB))MB nonpaged $([int]($m.PoolNonpagedBytes / 1MB))MB commit $([int]($m.CommittedBytes / 1MB))MB | cpu since last: $($top -join '; ')") + $s | Set-Content -Encoding utf8 $o
  curl.exe -s -o NUL -m 4 -X POST -H "Authorization: Bearer $env:GH_TOKEN" -H 'Content-Type: text/plain' --data-binary "@$o" "https://uploads.github.com/repos/$env:GITHUB_REPOSITORY/releases/$rel/assets?name=beat-$env:TAG-$($n.ToString('000')).txt" -w '%{http_code} ' | Add-Content "$dir\beat.rc"
  Start-Sleep -Milliseconds 700 }
