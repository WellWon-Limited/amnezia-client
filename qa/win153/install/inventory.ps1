$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'TribeVPN'
$service = Get-Service -Name 'Tribe-service'
if ($service.Status -ne 'Running') {
    Start-Service -Name 'Tribe-service'
    $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
}
$details = Get-CimInstance Win32_Service -Filter "Name='Tribe-service'"
$process = Get-Process -Id $details.ProcessId
if ($process.Path -ne (Join-Path $root 'Tribe-service.exe')) { throw "Unexpected service process path: $($process.Path)" }
Write-Host "Service=$($details.Name) State=$($details.State) PID=$($process.Id) Path=$($process.Path)"
foreach ($name in 'Tribe-service.exe', 'AmneziaVPN.exe') {
    $version = (Get-Item (Join-Path $root $name)).VersionInfo.FileVersion
    if ($version -ne '5.1.123.153') { throw "$name has unexpected installed version $version" }
}
$rows = @(foreach ($file in Get-ChildItem -LiteralPath $root -File -Recurse) {
    if ($file.Extension -notin '.exe','.dll','.sys','.cat','.msi') { continue }
    $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
    [pscustomobject]@{
        File = [IO.Path]::GetRelativePath($root, $file.FullName)
        SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        Status = [string]$sig.Status
        Publisher = $sig.SignerCertificate.Subject
        LeafSHA256 = if ($sig.SignerCertificate) { $sig.SignerCertificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) }
        TimestampSigner = $sig.TimeStamperCertificate.Subject
    }
})
$rows | Sort-Object File | Export-Csv -NoTypeInformation -Path "$env:RUNNER_TEMP/installed-signatures.csv"
$rows | Group-Object Status | Select-Object Name,Count | Format-Table
$rows | Where-Object { $_.File -in 'Tribe-service.exe','AmneziaVPN.exe','maintenancetool.exe' } | Format-List
if (@($rows | Where-Object Status -eq 'HashMismatch').Count) { throw 'Installed file has an invalid signature digest.' }
