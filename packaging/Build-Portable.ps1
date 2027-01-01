# Windows x64 portable v1.2 RC3 packaging. Run from a trusted source checkout.
[CmdletBinding()]
param(
    [string]$Python = "python",
    [string]$OutputDirectory = ""
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$repo = Split-Path -Parent $PSScriptRoot
if ($env:OS -ne "Windows_NT") { throw "Build on Windows, not Linux/macOS." }
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $repo ("portable-prototype-" + (Get-Date -Format yyyyMMdd-HHmmss))
}
$out = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw "Output directory already exists; choose a new path." }
foreach ($f in @("htl_security_toolkit.py","report_tools.py","windows_process.py","validate_reports.py","LICENSE")) {
    if (-not (Test-Path -LiteralPath (Join-Path $repo $f) -PathType Leaf)) { throw "Missing source file: $f" }
}

function Invoke-Checked {
    param([string]$Program,[string[]]$ArgList)
    & $Program @ArgList
    if ($LASTEXITCODE -ne 0) { throw "Native command failed (exit $LASTEXITCODE): $Program" }
}
Invoke-Checked $Python @("-c","import sys,struct,sysconfig; assert sys.version_info[:3] == (3,14,11) and struct.calcsize('P') == 8 and not sysconfig.get_config_var('Py_GIL_DISABLED'), 'Use standard non-free-threaded x64 Python 3.14.11 for RC3'; print(sys.version)")
$work = Join-Path ([IO.Path]::GetTempPath()) ("HTL-portable-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work,$out | Out-Null
try {
    Invoke-Checked $Python @("-m","venv",(Join-Path $work "venv"))
    $py = Join-Path $work "venv\Scripts\python.exe"
    Invoke-Checked $py @("-m","pip","install","--disable-pip-version-check","--only-binary=:all:","PyInstaller==6.22.3")
    Invoke-Checked $py @("-m","pip","check")
    Invoke-Checked $py @("-c","import tkinter; print('Tk',tkinter.TkVersion)")
    $common = @("-m","PyInstaller","--noconfirm","--clean","--onefile","--noupx","--paths",$repo,"--distpath",$out,"--specpath",$work)
    Invoke-Checked $py ($common + @("--workpath",(Join-Path $work "gui"),"--windowed","--name","HTL-Security-Toolkit",(Join-Path $repo "htl_security_toolkit.py")))
    Invoke-Checked $py ($common + @("--workpath",(Join-Path $work "cli"),"--console","--name","HTL-Security-Toolkit-CLI",(Join-Path $repo "htl_security_toolkit.py")))
    Invoke-Checked $py ($common + @("--workpath",(Join-Path $work "validator"),"--console","--name","HTL-Validate-Reports",(Join-Path $repo "validate_reports.py")))
    Invoke-Checked $py @((Join-Path $PSScriptRoot "Audit-Portable.py"),$out)
    Invoke-Checked $py @((Join-Path $PSScriptRoot "Generate-SBOM.py"),$out)
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "START-HERE-RC3.md") -Destination (Join-Path $out "START-HERE.md")
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Test-Portable.ps1") -Destination $out
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Finalize-Signed-SBOM.ps1") -Destination $out
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "THIRD-PARTY-NOTICES.md") -Destination $out
    Copy-Item -LiteralPath (Join-Path $repo "LICENSE") -Destination $out
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "README.md") -Destination (Join-Path $out "PORTABLE-RELEASE-CANDIDATE.md")
    Copy-Item -LiteralPath (Join-Path $repo "docs/V1.2-RELEASE-NOTES.md") -Destination $out
    Copy-Item -LiteralPath (Join-Path $repo "docs/V1.2-ACCEPTANCE-PLAN.md") -Destination $out
    & $py -m pip freeze | Set-Content -LiteralPath (Join-Path $out "build-dependencies.txt") -Encoding UTF8
    if ($LASTEXITCODE -ne 0) { throw "Could not record dependencies." }
    $checks = Get-ChildItem -LiteralPath $out -File -Filter "*.exe" | Sort-Object Name
    if (@($checks).Count -ne 3) { throw "Expected exactly three executables." }
    $checks | ForEach-Object { "{0}  {1}" -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name } |
        Set-Content -LiteralPath (Join-Path $out "SHA256SUMS.txt") -Encoding ASCII
    Write-Host "RC3 built: $out"
    Write-Host "Unsigned. Do not publish as a stable release. Run Test-Portable.ps1 next."
}
finally {
    # Delete only the unique temporary work directory created by this script.
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
