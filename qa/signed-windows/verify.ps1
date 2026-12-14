$ErrorActionPreference = 'Stop'
$pin = Get-Content "$PSScriptRoot/pin.json" -Raw | ConvertFrom-Json
$uri = [Uri]$pin.url
if ($uri.Scheme -ne 'https' -or $uri.Query -or $uri.UserInfo -or $uri.AbsolutePath -notlike '*5.1.122.152*.exe') {
    throw 'Expected a versioned HTTPS tester executable without credentials.'
}
if ($pin.line -notin 'legacy','modern' -or $pin.sha256 -notmatch '^[a-fA-F0-9]{64}$') {
    throw 'Invalid signed tester pin.'
}
$installer = Join-Path $env:RUNNER_TEMP 'TribeVPN-qa-installer.exe'
curl.exe --fail --silent --show-error --location --retry 3 --max-time 300 --output $installer -- $pin.url
if ($LASTEXITCODE) { throw "Tester download failed ($LASTEXITCODE)." }
$hash = (Get-FileHash $installer -Algorithm SHA256).Hash
Write-Host "Downloaded $($pin.line) tester $($pin.url) bytes=$((Get-Item $installer).Length) SHA256=$hash"
if ($hash -ne $pin.sha256) { throw 'Downloaded executable differs from the supplied signed digest.' }
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
    Sort-Object { [Version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if (-not $signtool) { throw 'No Windows SDK signtool found.' }
function Verify-Publisher([string]$path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or -not $sig.TimeStamperCertificate) {
        throw "$path signature=$($sig.Status), timestamp=$([bool]$sig.TimeStamperCertificate): $($sig.StatusMessage)"
    }
    $cert = $sig.SignerCertificate
    $publisher = $cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    $leaf = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
    Write-Host "File=$path; Status=$($sig.Status); Publisher=$publisher; LeafSHA256=$leaf; Timestamp signer=$($sig.TimeStamperCertificate.Subject)"
    if ($publisher -ne 'Wellwon Limited' -or $leaf -ne '62ecf21bcff25f83444febc4376640fe3e24fa8dce03ffe247e409780575d54c') {
        throw 'Unexpected publisher or leaf certificate.'
    }
    & $signtool.FullName verify /pa /all /v /tw $path
    if ($LASTEXITCODE) { throw "Timestamped Authenticode validation failed ($LASTEXITCODE)." }
}
Verify-Publisher $installer
if ($pin.line -eq 'legacy') {
    $out = Join-Path $env:RUNNER_TEMP 'nsis-inspection'
    $extraction = & 7z.exe x -y "-o$out" -- $installer 2>&1
    $extractExit = $LASTEXITCODE
    $extraction | Out-Host
    # Some 7-Zip versions warn about trailing bytes for the outer Authenticode certificate.
    if ($extractExit -ne 0 -and -not ($extractExit -eq 1 -and ($extraction -join "
") -match 'data after the end of archive')) {
        throw "Cannot inspect the embedded installer ($extractExit)."
    }
    $inner = @(Get-ChildItem $out -Recurse -File -Filter 'TribeVPN-installer.exe')
    if ($inner.Count -ne 1) { throw "Expected one embedded IFW installer, found $($inner.Count)." }
    $innerHash = (Get-FileHash $inner[0].FullName -Algorithm SHA256).Hash
    Write-Host "Embedded IFW SHA256=$innerHash"
    if ($innerHash -ne $pin.innerSha256) { throw 'Embedded IFW differs from the signed inner installer digest.' }
    Verify-Publisher $inner[0].FullName
}
"TRIBE_QA_INSTALLER_TYPE=$($pin.line)" | Out-File -Encoding utf8 -Append $env:GITHUB_ENV
