# HTL Security Toolkit v1.2 RC2 third-party redistribution review

**Evaluation only.** HTL's MIT LICENSE applies to HTL-authored code, not to all bundled components. This file is a guide to the original notices included in the candidate, not a substitute for them or a certification of redistribution compliance.

- `third-party-licenses/CPython/`: exact installed CPython license (including notices provided by its Windows distribution), and available installed Tcl/Tk notices. Python release: https://www.python.org/downloads/release/python-31411/
- `third-party-licenses/build-distributions/`: original notice files from the installed PyInstaller wheel and other build wheels when supplied. PyInstaller bootloader exception: https://pyinstaller.org/en/stable/license.html. Build-only dependencies are not automatically runtime dependencies.
- `third-party-licenses/embedded/`: notice files discovered in the three actual one-file archives, copied without rewriting.
- `build-runtime.json`: observed versions and notice hashes from the build environment. `build-dependencies.txt` records the resolved build packages, not a reproducible lock.
- `bundled-inventory.json`: exact embedded member names and SHA256 hashes, with Python archive module names. It is an inventory, not a complete legal or vulnerability SBOM. The outer executable hashes describe the *unsigned* candidate and must be regenerated after signing.

Before public release, reconcile the inventory against the applicable upstream notices, including CPython's bundled support libraries (Tcl/Tk, OpenSSL, compression and parsing libraries, libffi, and any others actually present). Check component versions and applicable advisories. Preserve the original copyright and license files. Review any Microsoft VC/runtime files under the applicable redistribution terms: https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files. The existence of a file in a runner or redistributable does not by itself establish HTL's permission to redistribute it. Resolve any missing notices or redistribution rights before publication; do not assume MIT covers them.

No endpoint scans, reports, or customer data are involved in the inventory. Code signing establishes publisher identity and integrity, not license compliance or absence of malware. Public signing and release require separate maintainer approval.
