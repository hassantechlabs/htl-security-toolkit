"""Create RC3's runtime provenance, installed notices and embedded archive inventory.

Run only inside the trusted Windows build venv after creating the three EXEs.
No endpoint collectors, network calls, or local endpoint report inputs.
"""
from __future__ import annotations

import hashlib
import importlib.metadata as metadata
import json
from pathlib import Path
import shutil
import ssl
import sys
import sysconfig
import tkinter
import zlib
import sqlite3
import pyexpat
from PyInstaller.archive.readers import CArchiveReader

EXPECTED = (
    "HTL-Security-Toolkit-CLI.exe",
    "HTL-Security-Toolkit.exe",
    "HTL-Validate-Reports.exe",
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def notice_name(name: str) -> bool:
    # Preserve original texts, not summaries or rewritten license terms.
    basename = name.replace("\\", "/").lower().split("/")[-1]
    return basename.startswith(("license", "licence", "copying", "notice", "copyright", "authors")) and not basename.endswith((".py", ".pyc", ".pyo", ".pyd", ".dll", ".exe"))


def write_json(path: Path, content: object) -> None:
    path.write_text(json.dumps(content, indent=2, ensure_ascii=True) + "\n",
                    encoding="utf-8")


def copy_notice(src: Path, dst: Path, notices: list[dict], root: Path,
                origin: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        raise RuntimeError(f"Duplicate notice path: {dst.name}")
    shutil.copyfile(src, dst)
    notices.append({"file": dst.relative_to(root).as_posix(), "origin": origin,
                    "sha256": sha(dst.read_bytes())})


def main() -> None:
    out = Path(sys.argv[1]).resolve(strict=True)
    candidate = sys.argv[2] if len(sys.argv) > 2 else "1.2-RC3"
    if candidate not in ("1.2-RC3", "1.2-RC4"):
        raise RuntimeError("Unexpected candidate")
    root = out / "third-party-licenses"
    root.mkdir()
    notices: list[dict] = []
    base = Path(sys.base_prefix)
    python_license = next((base / name for name in ("LICENSE.txt", "LICENSE")
                           if (base / name).is_file()), None)
    if python_license is None:
        raise RuntimeError("Installed CPython license not found; do not distribute.")
    copy_notice(python_license, root / "CPython" / python_license.name, notices,
                out, "Exact CPython installation root")
    for src in sorted((base / "tcl").rglob("*")):
        if src.is_file() and notice_name(src.name):
            copy_notice(src, root / "CPython" / src.relative_to(base), notices,
                        out, "Exact CPython Tcl/Tk installation")
    tool_distributions = sorted(metadata.distributions(),
                                key=lambda d: d.metadata["Name"].lower())
    pyinstaller_notices = 0
    for dist in tool_distributions:
        name = dist.metadata["Name"]
        for entry in sorted(dist.files or [], key=str):
            # Only license-named files or the formal dist-info/licenses directory.
            parts = Path(str(entry)).parts
            formal_notice = any(part.lower().endswith(".dist-info")
                                and i + 1 < len(parts) and parts[i + 1].lower() == "licenses"
                                for i, part in enumerate(parts))
            if not notice_name(str(entry)) and not formal_notice:
                continue
            if Path(str(entry)).is_absolute() or ".." in parts:
                continue
            src = Path(dist.locate_file(entry))
            if not src.is_file():
                continue
            # Only copy license/notice files, not ordinary package code.
            if src.suffix.lower() in (".py", ".pyc", ".pyo", ".pyd", ".dll", ".exe"):
                continue
            copy_notice(src, root / "build-distributions" / name / Path(*parts),
                        notices, out, f"{name} {dist.version} installed wheel")
            if name.lower() == "pyinstaller":
                pyinstaller_notices += 1
    if not pyinstaller_notices:
        raise RuntimeError("PyInstaller installed license files not found.")

    # Exact upstream notices from CPython's versioned PCbuild dependency references.
    source_root = Path(__file__).resolve().parent / "upstream-notices"
    provenance = json.loads((source_root / "UPSTREAM-SOURCES.json").read_text(encoding="utf-8"))
    for item in provenance["files"]:
        src = source_root / item["path"]
        payload = src.read_bytes()
        git_blob = hashlib.sha1(f"blob {len(payload)}\0".encode() + payload).hexdigest()
        if git_blob != item["git_blob_sha"]:
            raise RuntimeError(f"Upstream notice blob mismatch: {src.name}")
        copy_notice(src, root / "upstream" / item["path"], notices, out, item["url"])
    copy_notice(source_root / "UPSTREAM-SOURCES.json",
                root / "upstream" / "UPSTREAM-SOURCES.json", notices, out,
                "HTL provenance manifest for versioned CPython-source-deps notices")

    inventories = []
    for exe in EXPECTED:
        archive = CArchiveReader(str(out / exe))
        members = []
        for ix, (name, entry) in enumerate(sorted(archive.toc.items())):
            # PyInstaller 6.22.3 CArchiveReader TOC:
            # offset, compressed size, uncompressed size, compression flag, typecode
            kind = entry[-1]
            payload = archive.extract(name)
            record = {"name": name, "kind": kind, "size": len(payload),
                      "sha256": sha(payload)}
            if kind == "z":
                pyz = archive.open_embedded_archive(name)
                record["python_modules"] = sorted(pyz.toc)
            members.append(record)
            if notice_name(name) and kind not in ("z", "m", "M", "s"):
                basename = name.replace("\\", "/").split("/")[-1]
                dest = root / "embedded" / Path(exe).stem / f"{ix:04d}-{basename}"
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)
                notices.append({"file": dest.relative_to(out).as_posix(),
                                "origin": f"{exe}: {name}",
                                "sha256": sha(payload)})
        if not any(m["name"].lower().endswith("python314.dll") for m in members):
            raise RuntimeError(f"Expected Python 3.14 runtime not bundled: {exe}")
        inventories.append({"file": exe, "sha256_unsigned": sha((out / exe).read_bytes()),
                            "members": members})
    write_json(out / "bundled-inventory.json", {
        "format": "HTL archive inventory 1",
        "scope": "Embedded CArchive members, their SHA256, and PYZ module names; not a complete legal or vulnerability SBOM.",
        "executables": inventories,
    })
    write_json(out / "build-runtime.json", {
        "candidate": candidate,
        "python": sys.version,
        "architecture": "x64",
        "free_threaded": bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
        "pyinstaller": metadata.version("PyInstaller"),
        "openssl": ssl.OPENSSL_VERSION,
        "tcl": tkinter.Tcl().eval("info patchlevel"),
        "tk": str(tkinter.TkVersion),
        "zlib_runtime": zlib.ZLIB_RUNTIME_VERSION,
        "sqlite": sqlite3.sqlite_version,
        "expat": pyexpat.EXPAT_VERSION,
        "build_distributions": {d.metadata["Name"]: d.version for d in tool_distributions},
        "notices": notices,
        "notes": "Built from the recorded installed components. Build tool distributions are not necessarily embedded. Check archive inventory and upstream licenses before public distribution.",
    })
    print(f"PASS: {candidate} embedded archive inventory and {len(notices)} copied notices.")


if __name__ == "__main__":
    main()

