# Смоук-тест Windows-инсталлера Tribe VPN на CI-раннере (workflow tribe-windows.yml).
# Сценарии: обновление поверх опубликованной на сайте версии, повторная установка, удаление,
# установка из файла с именем TribeVPN.exe. Рядом стоит «оригинальная Amnezia» (служба
# AmneziaVPN-service + её логи) — инсталлер и деинсталлятор Tribe не должны её трогать.
# Каждый запуск инсталлера ограничен по времени: зависший диалог (Retry-цикл) = падение теста.
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [string]$PublishedUrl = 'https://tribevpn.com/dl/TribeVPN.exe',
    [string]$BuildDir = 'deploy\build'
)
$ErrorActionPreference = 'Stop'

$work = Join-Path $env:RUNNER_TEMP 'installer-smoke'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$installDir = Join-Path $env:ProgramFiles 'TribeVPN'
$maintenance = Join-Path $installDir 'maintenancetool.exe'
$tunnel = 'AmneziaWGTunnel$TribeVPN'
$failures = New-Object System.Collections.Generic.List[string]

function Step($text) { Write-Host "`n=== $text" }
function Check($ok, $text) {
    if ($ok) { Write-Host "OK   $text" } else { Write-Host "FAIL $text"; $failures.Add($text) }
}
function ServiceExists($name) { [bool](Get-Service -Name $name -ErrorAction SilentlyContinue) }

function RunTool($exe, [string[]]$argList, [int]$timeoutSec = 900) {
    Write-Host "> $exe $($argList -join ' ')"
    $out = Join-Path $work ("run-{0}.log" -f [guid]::NewGuid())
    $p = Start-Process -FilePath $exe -ArgumentList $argList -PassThru -NoNewWindow `
        -RedirectStandardOutput $out -RedirectStandardError "$out.err"
    $null = $p.Handle  # без этого ExitCode у Start-Process бывает пустым
    $finished = $p.WaitForExit($timeoutSec * 1000)
    if (-not $finished) { $p.Kill() }
    $text = ((Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content "$out.err" -Raw -ErrorAction SilentlyContinue))
    Write-Host $text
    # Исключение в скрипте инсталлера = сломанный сценарий, даже если код выхода «правильный».
    Check ($text -notmatch 'Exception while loading') "без исключений в скриптах инсталлера: $(Split-Path $exe -Leaf) $($argList[0])"
    if (-not $finished) {
        Write-Host "TIMEOUT after $timeoutSec s"
        return 'timeout'
    }
    Write-Host "exit=$($p.ExitCode)"
    return $p.ExitCode
}

function Install($file) { RunTool $file @('install', '--accept-licenses', '--accept-messages', '--confirm-command') }
function Uninstall() { RunTool $maintenance @('purge', '--default-answer', '--confirm-command') }

function ExpectedServiceHashes() {
    Get-ChildItem -Path $BuildDir -Recurse -Filter 'Tribe-service.exe' -ErrorAction SilentlyContinue |
        ForEach-Object { (Get-FileHash $_.FullName -Algorithm SHA256).Hash } | Sort-Object -Unique
}

function CheckInstalledFresh($label) {
    # отложенная зачистка старого деинсталлятора может стереть файлы ПОСЛЕ выхода инсталлера
    Start-Sleep -Seconds 20
    $files = @(Get-ChildItem -Path $installDir -Recurse -File -ErrorAction SilentlyContinue)
    Write-Host "${label}: файлов в $installDir — $($files.Count)"
    Check (Test-Path (Join-Path $installDir 'AmneziaVPN.exe')) "${label}: приложение AmneziaVPN.exe на месте"
    Check (Test-Path (Join-Path $installDir 'Tribe-service.exe')) "${label}: Tribe-service.exe на месте"
    Check ($files.Count -ge 50) "${label}: установка полная (файлов $($files.Count))"
    Check (Test-Path $maintenance) "${label}: maintenancetool.exe на месте"
    Check (ServiceExists 'Tribe-service') "${label}: служба Tribe-service зарегистрирована"
    $bin = (Get-CimInstance Win32_Service -Filter "Name='Tribe-service'" -ErrorAction SilentlyContinue).PathName
    Check ($bin -and $bin -like "*$installDir*") "${label}: Tribe-service указывает в $installDir ($bin)"
    $svcExe = Join-Path $installDir 'Tribe-service.exe'
    $expected = @(ExpectedServiceHashes)
    if ($expected.Count -gt 0 -and (Test-Path $svcExe)) {
        $actual = (Get-FileHash $svcExe -Algorithm SHA256).Hash
        Check ($expected -contains $actual) "${label}: Tribe-service.exe из новой сборки, а не старый залоченный"
    }
    CheckXrayPayload $label
    CheckAmneziaIntact $label
}

# Xray runtime next to the service: without any of these files the Xray path cannot start on a user's
# machine (tun2socks.exe + wintun.dll make the tunnel adapter, amnezia_xray.dll is the core linked into
# Tribe-service.exe, geoip.dat/geosite.dat are the routing data the core reads from the exe directory).
# tribe-xray-geo.sha256 = SHA256SUMS of the pinned cut pair ("<sha256>  <name>" per line); the installed
# pair must be exactly that pair, not a leftover of an older install.
$xrayPayload = @('amnezia_xray.dll', 'tun2socks.exe', 'wintun.dll', 'geoip.dat', 'geosite.dat', 'tribe-xray-geo.sha256')

function CheckXrayPayload($label) {
    foreach ($name in $xrayPayload) {
        $path = Join-Path $installDir $name
        Check (Test-Path $path -PathType Leaf) "${label}: Xray payload file next to Tribe-service.exe: $path"
    }
    $sums = Join-Path $installDir 'tribe-xray-geo.sha256'
    if (-not (Test-Path $sums -PathType Leaf)) { return }  # already reported as missing above
    $lines = @(Get-Content $sums | Where-Object { $_.Trim() -ne '' })
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($line in $lines) {
        if ($line.Trim() -match '^([0-9A-Fa-f]{64})\s+\*?(\S+)$') {
            $want = $Matches[1].ToUpperInvariant()
            $name = $Matches[2]
            $names.Add($name)
            $file = Join-Path $installDir $name
            $got = 'missing'
            if (Test-Path $file -PathType Leaf) { $got = (Get-FileHash $file -Algorithm SHA256).Hash }
            Check ($got -eq $want) "${label}: $name matches tribe-xray-geo.sha256 (expected $want, installed $got)"
        } else {
            Check $false "${label}: tribe-xray-geo.sha256 line is not '<sha256>  <name>': '$line'"
        }
    }
    $pair = ($names.Count -eq 2) -and ($names -contains 'geoip.dat') -and ($names -contains 'geosite.dat')
    Check $pair "${label}: tribe-xray-geo.sha256 lists exactly geoip.dat and geosite.dat (lists: $($names -join ', '))"
}

function CheckAmneziaIntact($label) {
    Check (ServiceExists 'AmneziaVPN-service') "${label}: служба оригинальной Amnezia цела"
    Check (Test-Path $amneziaMarker) "${label}: логи оригинальной Amnezia целы"
}

$setup = Join-Path $work 'TribeVPN-Setup.exe'
$asOldName = Join-Path $work 'TribeVPN.exe'
Copy-Item $Installer $setup -Force
Copy-Item $Installer $asOldName -Force

Step 'Подставная «оригинальная Amnezia»'
& sc.exe create AmneziaVPN-service 'binPath=' 'C:\Windows\System32\cmd.exe' 'start=' 'demand' | Out-Host
$amneziaLogDir = Join-Path $env:ProgramData 'AmneziaVPN\log'
New-Item -ItemType Directory -Force -Path $amneziaLogDir | Out-Null
$amneziaMarker = Join-Path $amneziaLogDir 'marker.txt'
Set-Content -Path $amneziaMarker -Value 'amnezia'

Step "Установка опубликованной версии ($PublishedUrl)"
$published = Join-Path $work 'TribeVPN-Published-Setup.exe'
Invoke-WebRequest -Uri $PublishedUrl -OutFile $published -UseBasicParsing
Check ((Install $published) -eq 0) 'опубликованная версия ставится'
& sc.exe start Tribe-service | Out-Host  # запущенная служба = залоченный exe, как у пользователя
Start-Sleep -Seconds 3
$legacy = (Test-Path (Join-Path $installDir 'post_uninstall.cmd')) -and
          ((Get-Content (Join-Path $installDir 'post_uninstall.cmd') -Raw) -match 'AmneziaVPN-service')
Write-Host "опубликованная версия со старым деинсталлятором: $legacy"

if ($legacy) {
    Step 'Новый инсталлер с именем TribeVPN.exe поверх старой версии -> понятный отказ, без зависания'
    $r = Install $asOldName
    Check (($r -ne 'timeout') -and ($r -ne 0)) 'инсталлер TribeVPN.exe отказался сразу'
    Check (Test-Path $maintenance) 'старая установка не тронута'
}

Step 'Обновление поверх опубликованной версии'
Check ((Install $setup) -eq 0) 'обновление прошло'
CheckInstalledFresh 'после обновления'

Step 'Повторная установка поверх новой версии'
& sc.exe start Tribe-service | Out-Host
Start-Sleep -Seconds 3
Check ((Install $setup) -eq 0) 'повторная установка прошла'
CheckInstalledFresh 'после повторной установки'

Step 'Обновление при запущенном Tribe (как у пользователя: окно спрятано в трей)'
$guiExe = Join-Path $installDir 'AmneziaVPN.exe'
$gui = $null
if (Test-Path $guiExe) { $gui = Start-Process -FilePath $guiExe -PassThru; Start-Sleep -Seconds 15 }
Check ($gui -and -not $gui.HasExited) 'GUI Tribe запущен перед обновлением'
Check ((Install $setup) -eq 0) 'обновление при запущенном Tribe прошло без зависания на «TribeVPN is active»'
CheckInstalledFresh 'после обновления при запущенном Tribe'
Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue | Stop-Process -Force

Step 'Удаление'
Check ((Uninstall) -eq 0) 'удаление прошло'
Start-Sleep -Seconds 3
Check (-not (ServiceExists 'Tribe-service')) 'служба Tribe-service снята'
Check (-not (ServiceExists $tunnel)) 'служба туннеля Tribe снята'
Check (-not (Test-Path $maintenance)) 'папка установки очищена'
CheckAmneziaIntact 'после удаления'

Step 'Чистая установка из файла с именем TribeVPN.exe (так его сохраняет браузер)'
Check ((Install $asOldName) -eq 0) 'установка из TribeVPN.exe не зависает на «TribeVPN is active»'
CheckInstalledFresh 'после установки из TribeVPN.exe'

# Silent self-update (release 148): the same path Tribe-service starts - the one-shot SYSTEM task runs
# deploy/tribe/tribe-update-runner.ps1 in session 0 over the installed published version. The service's
# half (pipe, caller, signatures, challenge) runs in windows-update-e2e.ps1; here the stage
# is written the way tribe_update_win.cpp writes it, then the real task, runner and installer run as SYSTEM.
$stageRoot = Join-Path $env:SystemRoot 'System32\config\systemprofile\AppData\Local\TribeVPN\update'
$runnerSrc = Join-Path $PSScriptRoot 'tribe-update-runner.ps1'

function InstalledFileVersion() {
    $exe = Join-Path $installDir 'AmneziaVPN.exe'
    if (Test-Path $exe) { return [string](Get-Item $exe).VersionInfo.FileVersion }
    return ''
}
function Marketing($v) { if (-not $v) { return '' }; $p = $v -split '\.'; return ($p[0..2] -join '.') }

# Waits for the runner's verdict: a status that is not in $pending (the statuses still being worked on).
function WaitRunner($label, [string[]]$pending = @('installing'), [int]$cycles = 180) {
    $result = Join-Path $stageRoot 'result.txt'
    $status = ''
    for ($i = 0; $i -lt $cycles; $i++) {
        Start-Sleep -Seconds 10
        if (Test-Path $result) { $status = ((Get-Content $result -Raw).Trim() -split '\s+')[0] }
        if ($status -and ($pending -notcontains $status)) { break }
    }
    Start-Sleep -Seconds 25  # the runner relaunches, cleans up and settles its task after writing the result
    for ($i = 0; $i -lt 12 -and (Get-ScheduledTask -TaskPath '\TribeVPN\' -TaskName 'Update' -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' }); $i++) { Start-Sleep -Seconds 5 }
    Write-Host "${label}: result = $(if (Test-Path $result) { (Get-Content $result -Raw).Trim() })"
    if (Test-Path (Join-Path $stageRoot 'runner.log')) { Get-Content (Join-Path $stageRoot 'runner.log') | Out-Host }
    $s0 = @(Get-Process -Name AmneziaVPN -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq 0 })
    Check ($s0.Count -eq 0) "${label}: no app left running as SYSTEM in session 0"
    return $status
}
function RunnerTaskThere() { return [bool](Get-ScheduledTask -TaskPath '\TribeVPN\' -TaskName 'Update' -ErrorAction SilentlyContinue) }
# A complete copy of the previous installation: one folder, the installation under files\, the marker last.
function BackupThere() {
    return (Test-Path (Join-Path $stageRoot 'previous\files\AmneziaVPN.exe')) -and (Test-Path (Join-Path $stageRoot 'previous\complete'))
}

# Empties the stage folder. One leftover is allowed, as in the service and the runner (they remove what they can and
# go on): the split tunnel driver is loaded until a reboot, so the installer moves its replaced file into its temporary
# folder (tmp\) under a random suffix and Windows refuses to delete it. Anything else that stays is a failure.
function ClearStage([switch]$KeepCopies) {
    if (-not (Test-Path $stageRoot)) { return }
    Get-ChildItem -LiteralPath $stageRoot -Force | Where-Object { -not ($KeepCopies -and $_.Name -like 'previous*') } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    $held = @(Get-ChildItem -LiteralPath $stageRoot -Recurse -Force -File | Where-Object {
        -not ($KeepCopies -and $_.FullName -like (Join-Path $stageRoot 'previous*')) -and
        $_.FullName -notlike (Join-Path $stageRoot 'tmp\mullvad-split-tunnel.sys.*') })
    if ($held.Count) { throw "the stage folder could not be emptied: $($held.FullName -join ', ')" }
}

# -SimulateFailure: the install "fails" after it ran (rollback). -SimulateRestoreFailure: ... and the copy back
# "fails" too (status failed, the copy must stay). -BadHash: the stage names another sha256 (refusal).
# -KeepCopies: a new stage the way the service makes it over an earlier one - everything goes except the
# copies of the previous installation (previous*).
function RunSilentUpdate($label, $file, $version, [switch]$SimulateFailure, [switch]$SimulateRestoreFailure, [switch]$BadHash, [switch]$KeepCopies) {
    ClearStage -KeepCopies:$KeepCopies
    New-Item -ItemType Directory -Force -Path $stageRoot | Out-Null
    Copy-Item $file (Join-Path $stageRoot 'TribeVPN-Setup.exe') -Force
    Copy-Item $runnerSrc (Join-Path $stageRoot 'runner.ps1') -Force
    if ($SimulateFailure) { Set-Content (Join-Path $stageRoot 'simulate-failure') 'ci' }
    if ($SimulateRestoreFailure) { Set-Content (Join-Path $stageRoot 'simulate-restore-failure') 'ci' }
    $sha = (Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($BadHash) { $sha = ('0' * 64) }
    $script:requestId = [guid]::NewGuid().ToString('N')
    $stage = @{ requestId = $script:requestId; version = (Marketing $version); sha256 = $sha;
                guiPid = 0; userSid = ''; sessionId = (Get-Process -Id $PID).SessionId; stagedAt = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); installDir = $installDir }
    ($stage | ConvertTo-Json -Compress) | Set-Content (Join-Path $stageRoot 'stage.json') -Encoding ascii
    Set-Content (Join-Path $stageRoot 'go') $script:requestId -Encoding ascii   # the service's permission, claimed by the runner
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $runner = Join-Path $stageRoot 'runner.ps1'
    $taskArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &quot;$runner&quot; -StageDir &quot;$stageRoot&quot;"
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled>
    <Hidden>true</Hidden><ExecutionTimeLimit>PT1H</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>$ps</Command><Arguments>$taskArgs</Arguments></Exec></Actions>
</Task>
"@
    $xmlFile = Join-Path $stageRoot 'task.xml'
    [System.IO.File]::WriteAllText($xmlFile, $xml, [System.Text.Encoding]::Unicode)
    & schtasks.exe /Create /TN '\TribeVPN\Update' /XML $xmlFile /F | Out-Host
    & schtasks.exe /Run /TN '\TribeVPN\Update' | Out-Host
    $status = WaitRunner $label
    $line = ''
    if (Test-Path (Join-Path $stageRoot 'result.txt')) { $line = (Get-Content (Join-Path $stageRoot 'result.txt') -Raw).Trim() }
    Check ((($line -split '\s+') + @('', '', '', ''))[3] -eq $script:requestId) "${label}: the result line carries the request id"
    if ($status -eq 'failed') {
        # A failed restore keeps the only way back and the task that retries it at the next boot.
        Check (BackupThere) "${label}: the copy of the previous installation is kept after a failed restore"
        Check (RunnerTaskThere) "${label}: the task stays for the boot retry"
    } else {
        Check (-not (RunnerTaskThere)) "${label}: one-shot task removed"
    }
    if ($status -eq 'rolled_back') {
        Check (-not (Test-Path (Join-Path $stageRoot 'previous'))) "${label}: rollback copy cleaned up after the health check"
    } elseif ($status -eq 'ok') {
        Check (BackupThere) "${label}: the copy of the previous installation waits for the first start of the new app"
    }
    return $status
}

Step 'Тихое обновление (SYSTEM, задача планировщика): опубликованная версия -> сбой установки -> откат'
$newVersion = InstalledFileVersion
Check ((Uninstall) -eq 0) 'удаление перед проверкой тихого обновления'
Start-Sleep -Seconds 3
Check ((Install $published) -eq 0) 'опубликованная версия ставится заново'
& sc.exe start Tribe-service | Out-Host
Start-Sleep -Seconds 3
$oldVersion = InstalledFileVersion
Write-Host "published $oldVersion, built $newVersion"
$r = RunSilentUpdate 'откат' $setup $newVersion -SimulateFailure
Check ($r -eq 'rolled_back') "откат: статус rolled_back (получили '$r')"
Check ((Marketing (InstalledFileVersion)) -eq (Marketing $oldVersion)) "откат: снова опубликованная версия $oldVersion (стоит $(InstalledFileVersion))"
Check ((Get-Service Tribe-service -ErrorAction SilentlyContinue).Status -eq 'Running') 'откат: служба Tribe-service работает'
Check (Test-Path $maintenance) 'откат: maintenancetool.exe на месте'
CheckXrayPayload 'после отката'
CheckAmneziaIntact 'после отката'

Step 'Тихое обновление (SYSTEM): отказ до установки (чужой sha256) ничего не трогает'
$r = RunSilentUpdate 'отказ' $setup $newVersion -BadHash
Check ($r -eq 'refused') "отказ: статус refused (получили '$r')"
Check ((Marketing (InstalledFileVersion)) -eq (Marketing $oldVersion)) "отказ: стоит прежняя версия $oldVersion (стоит $(InstalledFileVersion))"
Check ((Get-Service Tribe-service -ErrorAction SilentlyContinue).Status -eq 'Running') 'отказ: служба Tribe-service работает'
Check (-not (BackupThere)) 'отказ: копия установки не создавалась'

Step 'Тихое обновление (SYSTEM): сбой установки и сбой восстановления -> копия сохранена -> повтор (как при загрузке) возвращает версию'
$r = RunSilentUpdate 'сбой восстановления' $setup $newVersion -SimulateFailure -SimulateRestoreFailure
Check ($r -eq 'failed') "сбой восстановления: статус failed (получили '$r')"
Check (BackupThere) 'сбой восстановления: копия прежней установки на месте'
# A new update over the damaged installation (its services are stopped and unregistered) with the copy
# kept: nothing is installed, no copy is taken of the damaged files, the kept copy and its retry stay.
$keptStamp = (Get-Item (Join-Path $stageRoot 'previous\complete')).LastWriteTimeUtc
$r = RunSilentUpdate 'обновление поверх сбоя' $setup $newVersion -KeepCopies
Check ($r -eq 'failed') "обновление поверх сбоя: статус failed, новая установка не начата (получили '$r')"
Check ((BackupThere) -and ((Get-Item (Join-Path $stageRoot 'previous\complete')).LastWriteTimeUtc -eq $keptStamp)) 'обновление поверх сбоя: сохранённая копия та же, не заменена копией повреждённой установки'
Check (-not (Test-Path (Join-Path $stageRoot 'previous.new'))) 'обновление поверх сбоя: недостроенной копии нет'
# (the files on disk are the new version's already: the run before installed them and "failed" to restore)
Check (-not (Test-Path (Join-Path $stageRoot 'installer.log'))) 'обновление поверх сбоя: установщик не запускался'
& schtasks.exe /Run /TN '\TribeVPN\Update' | Out-Host   # what the boot trigger does after a restart
$r = WaitRunner 'повтор восстановления' @('installing', 'failed') 30   # the run starts from "failed"
Check ($r -eq 'rolled_back') "повтор восстановления: статус rolled_back (получили '$r')"
Check ((Marketing (InstalledFileVersion)) -eq (Marketing $oldVersion)) "повтор восстановления: снова версия $oldVersion (стоит $(InstalledFileVersion))"
Check ((Get-Service Tribe-service -ErrorAction SilentlyContinue).Status -eq 'Running') 'повтор восстановления: служба Tribe-service работает'
Check (-not (BackupThere)) 'повтор восстановления: копия убрана только после проверки здоровья'
Check (-not (RunnerTaskThere)) 'повтор восстановления: задача снята'
CheckXrayPayload 'после повтора восстановления'

Step 'Тихое обновление (SYSTEM): опубликованная версия -> новая сборка'
$r = RunSilentUpdate 'обновление' $setup $newVersion
Check ($r -eq 'ok') "тихое обновление: статус ok (получили '$r')"
Check ((Marketing (InstalledFileVersion)) -eq (Marketing $newVersion)) "тихое обновление: стоит $newVersion (стоит $(InstalledFileVersion))"
Check ((Get-Service Tribe-service -ErrorAction SilentlyContinue).Status -eq 'Running') 'тихое обновление: служба Tribe-service работает'
CheckInstalledFresh 'после тихого обновления'

Step 'Удаление после тихого обновления (метаданные IFW записаны от SYSTEM)'
Check ((Uninstall) -eq 0) 'удаление после тихого обновления прошло'
Start-Sleep -Seconds 3
Check (-not (ServiceExists 'Tribe-service')) 'после тихого обновления: служба снята при удалении'
Check (-not (Test-Path $maintenance)) 'после тихого обновления: папка установки очищена'

Step 'Итог'
if ($failures.Count -gt 0) {
    Write-Host "Провалено проверок: $($failures.Count)"
    $failures | ForEach-Object { Write-Host " - $_" }
    exit 1
}
Write-Host 'Все проверки инсталлера пройдены'
exit 0
