"""Generate evidence-based CycloneDX inventories for the unsigned portable candidate.

The build environment is deliberately separate from redistributed components.
Native members are identified by archive evidence; unknown/transitive/statically
linked components are explicitly incomplete rather than guessed. No endpoint I/O.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

EXPECTED = (
    "HTL-Security-Toolkit-CLI.exe",
    "HTL-Security-Toolkit.exe",
    "HTL-Validate-Reports.exe",
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256(value: str) -> list[dict]:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("Invalid SHA-256 in inventory.")
    return [{"alg": "SHA-256", "content": value.lower()}]


def prop(name: str, value: str) -> dict:
    return {"name": "htl:" + name, "value": str(value)}


def component(kind: str, ref: str, name: str, version: str | None = None, **extras) -> dict:
    result = {"type": kind, "bom-ref": ref, "name": name}
    if version:
        result["version"] = version
    result.update(extras)
    return result


def document(name: str, stage: str, candidate: str) -> dict:
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "component": component("application", "htl-app", name, "1.2",
                                   licenses=[{"license": {"id": "MIT"}}]),
            "properties": [
                prop("candidate", candidate),
                prop("artifact-stage", stage),
                prop("inventory-scope", "Observed components; incomplete transitive/static relationships. See bundled-inventory.json and THIRD-PARTY-NOTICES.md."),
            ],
        },
        "components": [],
        "dependencies": [],
        "compositions": [{"aggregate": "incomplete", "assemblies": ["htl-app"]}],
    }


def write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def generate(out: Path) -> None:
    runtime = json.loads((out / "build-runtime.json").read_text(encoding="utf-8"))
    inv = json.loads((out / "bundled-inventory.json").read_text(encoding="utf-8"))
    if runtime["candidate"] not in ("1.2-RC3", "1.2-RC4") or not runtime["python"].startswith("3.14.11 ") or runtime["free_threaded"]:
        raise RuntimeError("Unexpected runtime provenance.")
    if runtime["pyinstaller"] != "6.22.3":
        raise RuntimeError("Unexpected PyInstaller version.")
    candidate = runtime["candidate"]
    items = {record["file"]: record for record in inv["executables"]}
    if set(items) != set(EXPECTED) or len(inv["executables"]) != len(EXPECTED):
        raise RuntimeError("Unexpected executable inventory.")
    # Verify the recorded notices and payload hashes before emitting the BOM.
    for notice in runtime["notices"]:
        path = (out / notice["file"]).resolve(strict=True)
        if not path.is_relative_to(out) or not path.is_file() or digest(path) != notice["sha256"]:
            raise RuntimeError("Notice mismatch: " + notice["file"])
    if not runtime["notices"]:
        raise RuntimeError("No license notices supplied.")

    bom = document("HTL Security Toolkit portable Windows x64", "unsigned", candidate)
    refs = []
    named = {}
    relations = []
    for exe in EXPECTED:
        record = items[exe]
        current = digest(out / exe)
        if current != record["sha256_unsigned"]:
            raise RuntimeError("Unsigned executable hash mismatch: " + exe)
        ref = "htl-exe:" + exe
        refs.append(ref)
        files = []
        names = [m["name"].lower().replace("\\", "/") for m in record["members"]]
        basenames = {n.rsplit("/", 1)[-1] for n in names}
        for index, m in enumerate(record["members"]):
            # The full inventory retains all members and PYZ module names. The BOM
            # includes native executables/libraries separately, with actual bytes hashed.
            if m["name"].lower().endswith((".dll", ".pyd", ".exe")):
                files.append(component("file", f"native:{exe}:{index}", m["name"],
                                       hashes=sha256(m["sha256"]),
                                       properties=[prop("archive-member-of", exe)]))
        bom["components"].append(component("application", ref, exe, "1.2",
                                            hashes=sha256(current), components=files,
                                            properties=[prop("hash-scope", "unsigned whole file")]))
        deps = []

        def library(key: str, name: str, version: str | None, evidence: str, license_name: str | None = None) -> None:
            libref = "runtime:" + key
            if libref not in named:
                extra = {"properties": [prop("version-evidence", evidence)]}
                if license_name:
                    extra["licenses"] = [{"license": {"name": license_name}}]
                named[libref] = component("library", libref, name, version, **extra)
            deps.append(libref)

        if "python314.dll" not in basenames:
            raise RuntimeError("Python 3.14 runtime missing from " + exe)
        library("cpython", "CPython", runtime["python"].split()[0],
                "python314.dll present; version observed from the exact build interpreter",
                "Python Software Foundation License and accompanying terms")
        library("pyinstaller", "PyInstaller bootloader and frozen runtime", runtime["pyinstaller"],
                "One-file PyInstaller CArchive generated by pinned build tool",
                "PyInstaller GPL exception; see original installed notices")
        if any(n.startswith("tcl") and n.endswith(".dll") for n in basenames):
            library("tcl", "Tcl", runtime["tcl"], "Tcl DLL present; interpreter patchlevel observed")
        if any(n.startswith(("tk", "tcl9tk")) and n.endswith(".dll") for n in basenames):
            library("tk", "Tk", runtime["tk"], "Tk DLL present; observed Tk API major/minor version, patch unverified")
        if any(n.startswith(("libssl", "libcrypto")) and n.endswith(".dll") for n in basenames):
            parts = runtime["openssl"].split()
            library("openssl", "OpenSSL", parts[1] if len(parts) > 1 else runtime["openssl"],
                    "OpenSSL native library present; version observed in build interpreter")
        if any(n.startswith("sqlite3") and n.endswith(".dll") for n in basenames):
            library("sqlite", "SQLite", runtime["sqlite"],
                    "SQLite native library present; version observed in build interpreter")
        # Name components only where archive evidence exists. The versions tied
        # to source-deps below are source provenance, not independent binary
        # version extraction; the exact native member hashes remain available.
        if "libffi-8.dll" in basenames:
            library("libffi", "libffi", "3.4.4", "libffi-8.dll present; CPython v3.14.11 PCbuild source-deps reference")
        if "libtommath.dll" in basenames:
            library("libtommath", "LibTomMath", None, "libtommath.dll present; Tcl source-deps notice supplied, exact version not established")
        if "zlib1.dll" in basenames:
            library("zlib-ng", "zlib compatibility library (zlib-ng)", "2.2.5", "zlib1.dll present; CPython source-deps specifies zlib-ng 2.2.5; Python reports " + runtime["zlib_runtime"])
        if "pyexpat.pyd" in basenames:
            library("expat", "Expat", runtime["expat"].removeprefix("expat_"), "pyexpat.pyd present; observed pyexpat.EXPAT_VERSION")
        if "_bz2.pyd" in basenames:
            library("bzip2", "bzip2", "1.0.8", "_bz2.pyd present; CPython v3.14.11 PCbuild source-deps reference")
        if "_lzma.pyd" in basenames:
            library("xz", "XZ Utils liblzma", "5.2.5", "_lzma.pyd present; CPython v3.14.11 PCbuild source-deps reference; not command-line XZ tools")
        if "_decimal.pyd" in basenames:
            library("mpdecimal", "mpdecimal", "4.0.0", "_decimal.pyd present; CPython v3.14.11 PCbuild source-deps reference")
        if "_zstd.pyd" in basenames:
            library("zstd", "Zstandard", "1.6.0", "_zstd.pyd present; CPython v3.14.11 PCbuild source-deps reference")
        if any(n.startswith("vcruntime") and n.endswith(".dll") for n in basenames):
            if candidate == "1.2-RC4":
                approved = runtime["microsoft_runtime"]["files"]
                if set(approved) != {"vcruntime140.dll", "vcruntime140_1.dll"}:
                    raise RuntimeError("Unexpected Microsoft runtime provenance")
                actual = {m["name"].lower().replace("\\", "/").rsplit("/", 1)[-1]: m["sha256"]
                          for m in record["members"] if m["name"].lower().replace("\\", "/").rsplit("/", 1)[-1] in approved}
                if actual != {name: info["sha256"] for name, info in approved.items()}:
                    raise RuntimeError("Microsoft runtime member hash mismatch")
                versions = {info["version"] for info in approved.values()}
                if versions != {"14.52.37029.0"}:
                    raise RuntimeError("Unexpected RC4 Visual C++ runtime version")
                library("msvc", "Microsoft Visual C++ Runtime", versions.pop(),
                        "Exact embedded SHA256 matches authenticated Visual Studio Community 2026 VC145 x64 redistributable files; redistribution review pending")
            else:
                library("msvc", "Microsoft Visual C++ Runtime", None, "VCRUNTIME DLLs present; exact product version unverified; redistribution terms need review")
        if "ucrtbase.dll" in basenames:
            library("ucrt", "Microsoft Universal CRT", None, "ucrtbase.dll and API-set DLLs present; exact product version unverified; redistribution terms need review")
        relations.append({"ref": ref, "dependsOn": deps})
    bom["components"].extend(named.values())
    bom["dependencies"] = [{"ref": "htl-app", "dependsOn": refs}] + relations
    bom["compositions"][0]["assemblies"].extend(refs)
    write_json(out / "SBOM-unsigned.cdx.json", bom)

    build = document("HTL Security Toolkit portable build environment", "build-only", candidate)
    build["metadata"]["properties"].append(prop("scope-warning", "Installed build distributions are not automatically redistributed."))
    buildrefs = []
    for name, version in sorted(runtime["build_distributions"].items(), key=lambda item: item[0].lower()):
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        ref = "build:" + normalized
        buildrefs.append(ref)
        build["components"].append(component("library", ref, name, version,
                                             purl=f"pkg:pypi/{normalized}@{version}"))
    build["dependencies"] = [{"ref": "htl-app", "dependsOn": buildrefs}]
    write_json(out / "build-sbom.cdx.json", build)
    print(f"PASS: {candidate} CycloneDX unsigned and build-environment SBOMs; {len(runtime['notices'])} notices verified.")


if __name__ == "__main__":
    generate(Path(sys.argv[1]).resolve(strict=True))

