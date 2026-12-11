# Builds Qt 6.8.5 for "Tribe for Windows 7": the official open-source sources plus the crystalidea/qt6windows7
# qtbase backport (Windows 7 / 8 / 8.1 fallbacks for WaitOnAddress, CreateDXGIFactory2, per-monitor DPI,
# DnsQueryEx, WinRT imports, ...). Why 6.8.5: our Windows app is on Qt 6.10, which needs Windows 10 1809+;
# the backport exists up to 6.8.5 only, and its 6.8.4+ fixes (DPI scaling on 7, blank text on 8/8.1) are
# needed. Release, shared, MSVC (run inside the developer prompt of the pinned toolset), OpenSSL loaded at
# run time like the official binaries (the app ships its own libssl-3-x64.dll).
# TLS: only the OpenSSL backend is built (FEATURE_schannel=OFF). Windows 7 Schannel has TLS 1.2 off by default
# and no TLS 1.3, so a silent fall-back to it would break every API call there while a Windows 10+ runner
# stays green; without the Schannel plugin a missing OpenSSL is a loud failure instead.
# Every download is checked against sources.tsv (a zip by sha256, a git source by its full commit id). (Not named build-*: the fork's .gitignore drops *build-*.) Only the modules the client and the service use are built.
param(
    [Parameter(Mandatory = $true)][string]$Prefix,
    [Parameter(Mandatory = $true)][string]$Work,
    [string]$OpenSslRoot = 'C:\Program Files\OpenSSL'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Invoke-Checked([string]$what, [scriptblock]$cmd) {
    Write-Host "==> $what"
    & $cmd
    if ($LASTEXITCODE -ne 0) { throw "$what failed with exit code $LASTEXITCODE" }
}

$sources = Get-Content (Join-Path $here 'sources.tsv') | Where-Object { $_ -and -not $_.StartsWith('#') } | ForEach-Object {
    $c = $_ -split "`t"
    [pscustomobject]@{ Name = $c[0]; Url = $c[1]; Sha256 = $c[2] }
}
foreach ($d in 'dl', 's', 'b') { New-Item -ItemType Directory -Force -Path (Join-Path $Work $d) | Out-Null }

foreach ($s in $sources) {
    if ($s.Url.StartsWith('git+')) {
        # A git source is fetched at its full commit id and checked out detached: unlike a generated
        # codeload zip, the commit id is immutable.
        $dst = Join-Path $Work "s\$($s.Name)\src"
        if (Test-Path (Split-Path -Parent $dst)) { Remove-Item -Recurse -Force (Split-Path -Parent $dst) }
        New-Item -ItemType Directory -Force -Path $dst | Out-Null
        Invoke-Checked "git init $($s.Name)" { git -C $dst init -q }
        Invoke-Checked "git fetch $($s.Name)" { git -C $dst fetch -q --depth 1 $s.Url.Substring(4) $s.Sha256 }
        Invoke-Checked "git checkout $($s.Name)" { git -C $dst -c advice.detachedHead=false checkout -q FETCH_HEAD }
        $head = (git -C $dst rev-parse HEAD).Trim()
        if ($head -ne $s.Sha256) { throw "$($s.Name): HEAD $head, expected $($s.Sha256)" }
        continue
    }
    $zip = Join-Path $Work "dl\$($s.Name).zip"
    if (-not (Test-Path $zip)) {
        Invoke-Checked "download $($s.Name)" { curl.exe -fsSL --retry 5 --retry-delay 10 -o $zip $s.Url }
    }
    $hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
    if ($hash -ne $s.Sha256) { throw "$($s.Name): sha256 $hash, expected $($s.Sha256)" }
    $dst = Join-Path $Work "s\$($s.Name)"
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    Invoke-Checked "extract $($s.Name)" { 7z x -y "-o$dst" $zip | Out-Null }
}

function Get-Src([string]$name) {
    $dirs = @(Get-ChildItem -Directory (Join-Path $Work "s\$name"))
    if ($dirs.Count -ne 1) { throw "$($name): expected one top-level directory, found $($dirs.Count)" }
    return $dirs[0].FullName
}

# The backport: copy its qtbase tree over the official one (the method its README prescribes).
$qtbase = Get-Src 'qtbase'
$backport = Join-Path (Get-Src 'qt6windows7') 'qtbase'
Get-ChildItem -Recurse -File $backport | ForEach-Object {
    $rel = $_.FullName.Substring($backport.Length + 1)
    $target = Join-Path $qtbase $rel
    $state = if (Test-Path $target) { 'replaced' } else { 'added' }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
    Copy-Item -Force $_.FullName $target
    Write-Host "backport $state $rel"
}

$commonCmake = @('-DQT_BUILD_EXAMPLES=OFF', '-DQT_BUILD_TESTS=OFF')

# CMake is called directly (Qt 6 supports it), not configure.bat / qt-configure-module.bat: batch argument
# parsing splits "-DNAME=VALUE" at the "=".
$b = Join-Path $Work 'b\qtbase'
Invoke-Checked 'configure qtbase' {
    cmake -G Ninja -S $qtbase -B $b "-DCMAKE_INSTALL_PREFIX=$Prefix" -DCMAKE_BUILD_TYPE=Release `
        -DFEATURE_openssl=ON -DFEATURE_openssl_runtime=ON -DFEATURE_openssl_linked=OFF -DFEATURE_schannel=OFF `
        "-DOPENSSL_ROOT_DIR=$OpenSslRoot" @commonCmake
}
Invoke-Checked 'build qtbase' { cmake --build $b --parallel }
Invoke-Checked 'install qtbase' { cmake --install $b }
$tls = Join-Path $Prefix 'plugins\tls'
if (-not (Test-Path (Join-Path $tls 'qopensslbackend.dll'))) { throw 'qtbase built without the OpenSSL TLS backend' }
if (Test-Path (Join-Path $tls 'qschannelbackend.dll')) { throw 'qtbase built the Schannel TLS backend (must be off)' }
$opensslv = Get-Content (Join-Path $OpenSslRoot 'include\openssl\opensslv.h') -Raw
$opensslHeaders = [regex]::Match($opensslv, 'OPENSSL_FULL_VERSION_STR\s+"([^"]+)"').Groups[1].Value
if (-not $opensslHeaders.StartsWith('3.')) { throw "OpenSSL headers at $OpenSslRoot are '$opensslHeaders', expected 3.x" }
$toolchain = Join-Path $Prefix 'lib\cmake\Qt6\qt.toolchain.cmake'

$modules = [ordered]@{
    'qtshadertools'   = @()
    'qtsvg'           = @()
    'qtdeclarative'   = @()
    'qtremoteobjects' = @()
    'qt5compat'       = @()
    # Only the Linguist tools (lrelease/lupdate) are needed by the client build.
    'qttools'         = @('-DFEATURE_assistant=OFF', '-DFEATURE_designer=OFF', '-DFEATURE_distancefieldgenerator=OFF',
                          '-DFEATURE_pixeltool=OFF', '-DFEATURE_qtdiag=OFF', '-DFEATURE_qtplugininfo=OFF',
                          '-DFEATURE_qdoc=OFF', '-DFEATURE_clang=OFF', '-DFEATURE_qtattributionsscanner=OFF')
}
foreach ($m in $modules.Keys) {
    $b = Join-Path $Work "b\$m"
    $extra = $commonCmake + $modules[$m]
    Invoke-Checked "configure $m" {
        cmake -G Ninja -S (Get-Src $m) -B $b "-DCMAKE_TOOLCHAIN_FILE=$toolchain" "-DCMAKE_INSTALL_PREFIX=$Prefix" `
            -DCMAKE_BUILD_TYPE=Release @extra
    }
    Invoke-Checked "build $m" { cmake --build $b --parallel }
    Invoke-Checked "install $m" { cmake --install $b }
}

$cl = (cmd /c 'cl 2>&1' | Select-Object -First 1) -join ''
$info = @(
    'Qt 6.8.5 for Tribe for Windows 7 (deploy/win7/qt/make-qt.ps1)',
    "compiler: $cl",
    "backport: $(($sources | Where-Object Name -eq 'qt6windows7').Sha256)",
    "windows sdk: $env:WindowsSDKVersion",
    "openssl headers: $opensslHeaders (runtime loading; TLS plugins: $((Get-ChildItem $tls -Name) -join ', '))",
    "modules: qtbase $($modules.Keys -join ' ')"
)
Set-Content -Path (Join-Path $Prefix 'tribe-win7-qt.txt') -Value $info -Encoding utf8
$info | ForEach-Object { Write-Host $_ }
