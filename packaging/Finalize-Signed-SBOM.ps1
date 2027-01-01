# Finalize the whole-file hash evidence after authorized local signing.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$BuildDirectory,
      [string]$Publisher = "Hassan Abouelkheir")
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$out = (Resolve-Path -LiteralPath $BuildDirectory).Path
$expected = @("HTL-Security-Toolkit-CLI.exe","HTL-Security-Toolkit.exe","HTL-Validate-Reports.exe")
$raw = Get-Content -LiteralPath (Join-Path $out "SBOM-unsigned.cdx.json") -Raw | ConvertFrom-Json
$inventory = Get-Content -LiteralPath (Join-Path $out "bundled-inventory.json") -Raw | ConvertFrom-Json
$stage = @($raw.metadata.properties | Where-Object name -eq "htl:artifact-stage")
if ($stage.Count -ne 1 -or $stage[0].value -ne "unsigned") { throw "Unexpected unsigned SBOM metadata." }
$lines = @()
foreach ($name in $expected) {
    $path = Join-Path $out $name
    $component = @($raw.components | Where-Object { $_.'bom-ref' -eq "htl-exe:$name" })
    $record = @($inventory.executables | Where-Object file -eq $name)
    if ($component.Count -ne 1 -or $record.Count -ne 1 -or
        $component[0].hashes[0].content -ne $record[0].sha256_unsigned) { throw "Unsigned evidence mismatch: $name" }
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne "Valid" -or $null -eq $sig.TimeStamperCertificate -or
        $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -ne $Publisher) {
        throw "Signature, timestamp or publisher verification failed: $name"
    }
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    $component[0].hashes[0].content = $hash
    ($component[0].properties | Where-Object name -eq "htl:hash-scope").value = "signed whole file"
    $lines += "$hash  $name"
}
$stage[0].value = "signed"
$raw.metadata.timestamp = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
$raw.version = 2
$final = Join-Path $out "SBOM.cdx.json"
if (Test-Path -LiteralPath $final) { throw "Final signed SBOM already exists; preserve it." }
[IO.File]::WriteAllText($final, ($raw | ConvertTo-Json -Depth 100) + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
$lines | Set-Content -LiteralPath (Join-Path $out "SHA256SUMS.txt") -Encoding ASCII
Write-Host "PASS: Signed whole-file hashes and publisher verified. Original unsigned evidence retained."
