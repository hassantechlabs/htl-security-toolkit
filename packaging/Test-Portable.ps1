# Synthetic acceptance tests for the Windows portable prototype.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$BuildDirectory)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
if ($env:OS -ne "Windows_NT") { throw "Run on Windows." }
$out = (Resolve-Path -LiteralPath $BuildDirectory).Path
$gui = Join-Path $out "HTL-Security-Toolkit.exe"
$cli = Join-Path $out "HTL-Security-Toolkit-CLI.exe"
$validator = Join-Path $out "HTL-Validate-Reports.exe"
$expected = @($gui,$cli,$validator)
foreach ($exe in $expected) {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Missing executable: $exe" }
}
$lines = @(Get-Content -LiteralPath (Join-Path $out "SHA256SUMS.txt"))
if ($lines.Count -ne 3) { throw "Expected 3 checksums." }
foreach ($exe in $expected) {
    $name = Split-Path -Leaf $exe
    $line = "{0}  {1}" -f (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant(),$name
    if ($lines -cnotcontains $line) { throw "Checksum mismatch: $name" }
}
function Invoke-Checked {
    param([string]$Program,[string[]]$ArgList)
    & $Program @ArgList
    if ($LASTEXITCODE -ne 0) { throw "Native command failed (exit $LASTEXITCODE): $Program" }
}
function Assert-Rejected {
    param([string]$Program,[string[]]$ArgList)
    # Negative tests intentionally return nonzero. Capture output locally.
    $p = Start-Process -FilePath $Program -ArgumentList $ArgList -Wait -PassThru -NoNewWindow
    if ($p.ExitCode -eq 0) { throw "Expected a rejected request." }
}
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("HTL demo check " + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    # Work in a new empty directory, never scan a runner or real endpoint.
    Push-Location $tmp
    try {
        # Copy the verified binaries to a path containing spaces to test relocation.
        $relocated = Join-Path $tmp "Portable apps"
        New-Item -ItemType Directory -Path $relocated | Out-Null
        Copy-Item -LiteralPath $expected -Destination $relocated
        $cli = Join-Path $relocated "HTL-Security-Toolkit-CLI.exe"
        $validator = Join-Path $relocated "HTL-Validate-Reports.exe"
        $v = @(Invoke-Checked $cli @("--version")) -join " "
        if ($v -notmatch "1\.1\.1") { throw "Unexpected baseline version: $v" }
        Invoke-Checked $cli @("--check-runtime")
        Invoke-Checked $cli @("--demo","--scan","--output","demo-one.json")
        Invoke-Checked $cli @("--demo","--scan","--output","demo-two.json")
        Invoke-Checked $cli @("--demo","--scan","--output","demo.html")
        if (-not (Test-Path -LiteralPath "demo.html" -PathType Leaf)) { throw "Missing demo HTML." }
        Invoke-Checked $validator @("demo-one.json")
        $full = Get-Content -Raw -LiteralPath "demo-one.json" | ConvertFrom-Json
        if ($full.mode -ne "demo") { throw "Expected synthetic report." }
        Invoke-Checked $cli @("--redact-from","demo-one.json","--output","share.json")
        Invoke-Checked $cli @("--redact-from","demo-one.json","--output","share.html")
        Invoke-Checked $validator @("share.json","--html","share.html","--privacy")
        Invoke-Checked $cli @("--compare","demo-one.json","demo-two.json","--output","comparison.json")
        Invoke-Checked $cli @("--compare","demo-one.json","demo-two.json","--output","comparison.html")
        Invoke-Checked $validator @("comparison.json","--html","comparison.html","--privacy")
        $stdout = @(Invoke-Checked $cli @("--demo","--scan","--redact")) -join [Environment]::NewLine
        $null = ConvertFrom-Json -InputObject $stdout -ErrorAction Stop
        $before = (Get-FileHash -LiteralPath "demo-one.json").Hash
        Assert-Rejected $cli @("--redact-from","demo-one.json","--output","demo-one.json")
        if ((Get-FileHash -LiteralPath "demo-one.json").Hash -ne $before) { throw "Input was changed." }
        Set-Content -LiteralPath "invalid.json" -Value '{"unexpected":"example"}' -Encoding ASCII
        Assert-Rejected $validator @("invalid.json","--privacy")
        Write-Host "PASS: hashes, version, synthetic CLI exports, validator, redaction, comparison, JSON stdout, negative tests."
        Write-Host "GUI and authorized live collector acceptance remain MANUAL and are not claimed by this check."
    } finally { Pop-Location }
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
}
