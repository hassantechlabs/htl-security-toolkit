"""Build an unsigned RC4 on an authorized Windows x64 development machine.

All project-controlled working files, caches and output go under D:\\HTL.
Uses the exact RC3 application sources, a fresh venv and explicitly selected
Visual Studio Community 2026 release redistributable DLLs. No signing/publishing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import sysconfig
import uuid

CANDIDATE = "1.2-RC4"
VERSION = "14.52.37029.0"
REDIST_REL = r"VC\Redist\MSVC\14.52.37025\x64\Microsoft.VC145.CRT"
REDIST_NAMES = {"vcruntime140.dll", "vcruntime140_1.dll"}
TARGETS = {
    "HTL-Security-Toolkit": ("htl_security_toolkit.py", "--windowed"),
    "HTL-Security-Toolkit-CLI": ("htl_security_toolkit.py", "--console"),
    "HTL-Validate-Reports": ("validate_reports.py", "--console"),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def basename(name):
    return name.replace("\\", "/").rsplit("/", 1)[-1].lower()


def os_runtime(name):
    name = basename(name)
    return name == "ucrtbase.dll" or (
        name.startswith(("api-ms-win-", "ext-ms-win-")) and name.endswith(".dll")
    )


def filter_toc(entries, redist, add_crt=False):
    """Remove bundled Windows UCRT/API sets; use only verified CRT DLL sources."""
    result = []
    for entry in entries:
        name, source, kind = entry
        leaf = basename(name)
        if os_runtime(name) or os_runtime(source) or leaf in REDIST_NAMES or basename(source) in REDIST_NAMES:
            continue
        if leaf.startswith(("vcruntime", "msvcp140", "concrt140")) and leaf.endswith(".dll"):
            raise RuntimeError(f"Unexpected VC runtime member: {name}")
        result.append(entry)
    if add_crt:
        for leaf in sorted(REDIST_NAMES):
            result.append((leaf, str(Path(redist) / leaf), "BINARY"))
    return result


def run(*args, capture=False, env=None):
    return subprocess.run(
        [str(arg) for arg in args], check=True, text=True,
        stdout=subprocess.PIPE if capture else None, env=env,
    ).stdout


def valid_microsoft_runtime_signature(meta):
    """Require Windows-trusted signing, exact release version and Microsoft identity."""
    publishers = {"Microsoft Corporation", "Microsoft Windows Software Compatibility Publisher"}
    return (
        meta.get("Version") == VERSION
        and meta.get("Status") == "Valid"
        and meta.get("Publisher") in publishers
        and meta.get("SignatureType") in {"Authenticode", "Catalog"}
        and bool(re.search(r"(?:^|,\s*)O=Microsoft Corporation(?:,|$)", meta.get("Subject", ""), re.IGNORECASE))
    )


def validate_redist(redist):
    """Read Microsoft file version, Authenticode state, and exact SHA256."""
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = r"""
$ErrorActionPreference='Stop'
$p = $env:HTL_REDIST_FILE
$f = Get-Item -LiteralPath $p
$s = Get-AuthenticodeSignature -LiteralPath $p
[PSCustomObject]@{
  Version = $f.VersionInfo.FileVersion
  Status = [string]$s.Status
  Publisher = if ($s.SignerCertificate) {
    $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
  } else { '' }
  Subject = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '' }
  Issuer = if ($s.SignerCertificate) { $s.SignerCertificate.Issuer } else { '' }
  SignatureType = [string]$s.SignatureType
} | ConvertTo-Json -Compress
"""
    record = {}
    for name in sorted(REDIST_NAMES):
        p = (redist / name).resolve(strict=True)
        raw = p.read_bytes()
        if raw[:2] != b"MZ" or raw[struct.unpack_from("<I", raw, 0x3C)[0]:][:6] != b"PE\0\0\x64\x86":
            raise RuntimeError(f"Not a Windows x64 DLL: {name}")
        meta = json.loads(run(ps, "-NoProfile", "-NonInteractive", "-Command", command,
                              capture=True, env={**os.environ, "HTL_REDIST_FILE": str(p)}))
        if not valid_microsoft_runtime_signature(meta):
            raise RuntimeError(f"Unexpected runtime version or signature: {name}: {meta}")
        record[name] = {"version": meta["Version"], "publisher": meta["Publisher"],
                        "authenticode": meta["Status"], "signature_type": meta["SignatureType"],
                        "signer_subject": meta["Subject"], "signer_issuer": meta["Issuer"],
                        "sha256": digest(p)}
        print(f"PASS: Microsoft {name} {VERSION}; {meta['Publisher']} ({meta['SignatureType']}); SHA256 {record[name]['sha256']}", flush=True)
    return record


def verify_inventory(inventory, expected):
    for exe in inventory["executables"]:
        members = exe["members"]
        blocked = [m["name"] for m in members if os_runtime(m["name"])]
        if blocked:
            raise RuntimeError(f"Unexpected OS runtime in {exe['file']}: {blocked}")
        actual = {}
        for m in members:
            name = basename(m["name"])
            if name in REDIST_NAMES:
                if name in actual or m["name"].lower() != name:
                    raise RuntimeError(f"Duplicate or misplaced CRT: {m['name']}")
                actual[name] = m["sha256"]
            elif name.startswith(("vcruntime", "msvcp140", "concrt140")) and name.endswith(".dll"):
                raise RuntimeError(f"Unexpected VC runtime member: {m['name']}")
        if actual != {name: d["sha256"] for name, d in expected.items()}:
            raise RuntimeError(f"Embedded CRT hash mismatch: {exe['file']}")
        print(f"PASS: {exe['file']} contains exact verified CRT bytes; no bundled UCRT/API sets", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=r"D:\HTL")
    parser.add_argument("--redist", default=str(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) /
                        "Microsoft Visual Studio/18/Community" / REDIST_REL))
    args = parser.parse_args()
    if os.name != "nt" or sys.version_info[:3] != (3, 14, 11) or struct.calcsize("P") != 8 or sysconfig.get_config_var("Py_GIL_DISABLED"):
        raise SystemExit("Use standard x64 Python 3.14.11 on Windows.")
    root = Path(args.root).resolve(strict=True)
    repo = Path(__file__).resolve().parent.parent
    packaging = repo / "packaging"
    if root.drive.upper() != "D:" or not repo.is_relative_to(root):
        raise SystemExit("Checkout and workspace must be on D: under the specified root.")
    redist = Path(args.redist).resolve(strict=True)
    # Exact non-preview, non-debug release directory. Version and signature checked below.
    if redist.parts[-5:] != Path(REDIST_REL).parts[-5:]:
        raise SystemExit("Select the verified Visual Studio VC145 x64 release redist directory.")
    dirs = {"TEMP": root / "Temp", "TMP": root / "Temp",
            "PIP_CACHE_DIR": root / "Cache/pip",
            "PYINSTALLER_CONFIG_DIR": root / "Cache/PyInstaller",
            "PYTHONPYCACHEPREFIX": root / "Cache/pycache"}
    for key, path in dirs.items():
        path.mkdir(parents=True, exist_ok=True)
        if not path.resolve().is_relative_to(root):
            raise SystemExit(f"Cache or temp path escapes D-drive workspace: {path}")
        os.environ[key] = str(path)
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    os.environ["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    # Do not inherit user pip configuration or extra package index credentials.
    os.environ["PIP_CONFIG_FILE"] = os.devnull
    for key in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_TRUSTED_HOST", "PIP_FIND_LINKS"):
        os.environ.pop(key, None)
    os.environ["PIP_INDEX_URL"] = "https://pypi.org/simple"
    os.chdir(repo)
    expected = validate_redist(redist)
    ident = uuid.uuid4().hex[:12]
    work = root / "Temp" / ("RC4-" + ident)
    build_parent = root / "Builds" / "v1.2-RC4"
    build_parent.mkdir(parents=True, exist_ok=True)
    if not build_parent.resolve().is_relative_to(root):
        raise SystemExit("Build path escapes D-drive workspace.")
    out = build_parent / ("Unsigned-" + ident)
    work.mkdir()
    out.mkdir()
    print(f"BUILD WORK: {work}\nUNSIGNED OUTPUT: {out}", flush=True)
    try:
        run(sys.executable, "-B", "-m", "venv", work / "venv")
        py = work / "venv/Scripts/python.exe"
        run(py, "-B", "-m", "pip", "install", "--only-binary=:all:", "PyInstaller==6.22.3")
        run(py, "-B", "-m", "pip", "check")
        run(py, "-B", "-c", "import tkinter; print('Tk', tkinter.TkVersion)")
        run(py, "-B", "-m", "unittest", "discover")
        makespec = work / "venv/Scripts/pyi-makespec.exe"
        for name, (source, mode) in TARGETS.items():
            run(makespec, "--onefile", "--noupx", "--paths", repo,
                "--specpath", work, "--name", name, mode,
                *[arg for dll in sorted(REDIST_NAMES)
                  for arg in ("--add-binary", str(redist / dll) + ":.")],
                repo / source)
            spec = work / (name + ".spec")
            code = spec.read_text(encoding="utf-8")
            marker = "pyz = PYZ("
            if code.count(marker) != 1:
                raise RuntimeError("Unexpected generated PyInstaller spec layout")
            insertion = (
                f"import sys\nsys.path.insert(0, {str(packaging)!r})\n"
                "from importlib import import_module\n"
                "_htl_filter = import_module('Build-RC4').filter_toc\n"
                f"a.binaries = _htl_filter(a.binaries, {str(redist)!r}, True)\n"
                f"a.datas = _htl_filter(a.datas, {str(redist)!r})\n\n"
            )
            spec.write_text(code.replace(marker, insertion + marker), encoding="utf-8")
            run(py, "-B", "-m", "PyInstaller", "--noconfirm", "--clean",
                "--distpath", out, "--workpath", work / name, spec)
        run(py, "-B", packaging / "Audit-Portable.py", out, CANDIDATE)
        invpath = out / "bundled-inventory.json"
        inventory = json.loads(invpath.read_text(encoding="utf-8"))
        verify_inventory(inventory, expected)
        runtimepath = out / "build-runtime.json"
        runtime = json.loads(runtimepath.read_text(encoding="utf-8"))
        runtime["microsoft_runtime"] = {
            "source": "Visual Studio Community 2026 " + REDIST_REL,
            "files": expected,
            "ucrt": "Windows operating system supplied; not bundled",
            "redistribution_status": "pending final terms and distribution review",
        }
        runtimepath.write_text(json.dumps(runtime, indent=2) + "\n", encoding="utf-8")
        run(py, "-B", packaging / "Generate-SBOM.py", out)
        copies = {
            packaging / "START-HERE-RC4.md": "START-HERE.md",
            packaging / "Test-Portable.ps1": "Test-Portable.ps1",
            packaging / "Finalize-Signed-SBOM.ps1": "Finalize-Signed-SBOM.ps1",
            packaging / "THIRD-PARTY-NOTICES.md": "THIRD-PARTY-NOTICES.md",
            packaging / "README.md": "PORTABLE-RELEASE-CANDIDATE.md",
            repo / "LICENSE": "LICENSE",
            repo / "docs/V1.2-RELEASE-NOTES.md": "V1.2-RELEASE-NOTES.md",
            repo / "docs/V1.2-ACCEPTANCE-PLAN.md": "V1.2-ACCEPTANCE-PLAN.md",
        }
        for src, dest in copies.items():
            if src.name == "LICENSE" or src.suffix == ".ps1":
                shutil.copyfile(src, out / dest)
            else:
                doc = src.read_text(encoding="utf-8").replace("RC3", "RC4")
                if dest == "PORTABLE-RELEASE-CANDIDATE.md":
                    doc = doc.replace(
                        r".\packaging\Build-Portable.ps1 -Python python -OutputDirectory .\portable-prototype",
                        r"py -3.14 -B .\packaging\Build-RC4.py --root D:\HTL",
                    ).replace("The CI workflow constructs", "The preceding RC3 CI workflow constructs")
                (out / dest).write_text(doc, encoding="utf-8")
        (out / "build-dependencies.txt").write_text(run(py, "-B", "-m", "pip", "freeze", capture=True), encoding="utf-8")
        exes = sorted(out.glob("*.exe"))
        if {p.stem for p in exes} != set(TARGETS):
            raise RuntimeError("Expected exactly the three application executables")
        (out / "SHA256SUMS.txt").write_text("".join(f"{digest(p)}  {p.name}\n" for p in exes), encoding="ascii")
        print(f"PASS: RC4 unsigned build and archive verification: {out}", flush=True)
    except BaseException:
        print(f"BUILD FAILED. Do not sign or distribute partial output. Inspect {work} and {out}.", file=sys.stderr)
        raise
    # Retain diagnostic work on D: until maintainer decides to clean it up.
    print("Evaluation only. Next: independent inventory/SBOM, regression, signing, and redistribution review.")


if __name__ == "__main__":
    main()
