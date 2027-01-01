# HTL Security Toolkit v1.2 RC3 portable Windows release candidate

This builds the versioned v1.2 portable release candidate for evaluation. The GUI and CLI report v1.2, while preserving v1.0 through v1.1.1 report compatibility and privacy schema 1. No public release, installation, elevation, or new collector behavior is introduced.

## Build on a trusted Windows x64 workstation

Use standard (not free-threaded) 64-bit Python 3.14.11 with Tkinter on the build machine. A network connection to PyPI is needed to install the pinned PyInstaller 6.22.3 build tool and its dependencies in a temporary venv. The intended user does not need a separate Python installation. From the repository root:

    .\packaging\Build-Portable.ps1 -Python python -OutputDirectory .\portable-prototype
    .\packaging\Test-Portable.ps1 -BuildDirectory .\portable-prototype

Choose a new destination directory; the build will not overwrite an existing one.

## Output (unsigned, evaluation only)

- HTL-Security-Toolkit.exe: windowed GUI; double-click to open. Launch with --demo for synthetic data.
- HTL-Security-Toolkit-CLI.exe: console application with original options and machine-readable stdout.
- HTL-Validate-Reports.exe: console report validator.
- SHA256SUMS.txt, build-dependencies.txt, build-runtime.json, bundled-inventory.json, SBOM-unsigned.cdx.json, build-sbom.cdx.json, START-HERE.md, Test-Portable.ps1, Finalize-Signed-SBOM.ps1, LICENSE, THIRD-PARTY-NOTICES.md, third-party-licenses/, PORTABLE-RELEASE-CANDIDATE.md, V1.2-RELEASE-NOTES.md, V1.2-ACCEPTANCE-PLAN.md. Original notices and exact archive inventories are collected at build time. The CycloneDX documents separate actual observed runtime members from build-tool distributions and mark incomplete relationships. After signing, run Finalize-Signed-SBOM.ps1 if allowed to produce SBOM.cdx.json and signed-file checksums; redistribution reconciliation remains a release gate.

Standalone executables embed Python and may extract temporary runtime files at startup. Windows PowerShell is still required for real endpoint collectors. No admin privileges are required. Do not run on unauthorized equipment. Do not bypass SmartScreen, endpoint protection or employer policy. Executables are not signed, and checksums verify integrity, not publisher trust.

## Release gates

1. Automated Windows x64 build, source unit tests, synthetic CLI/validator and checksum acceptance, including relocation to a directory with spaces. The CLI `--check-runtime` check launches the operating system's PowerShell with a fixed synthetic expression, without querying the endpoint; it tests the actual bundled subprocess boundary.
2. Independently verify on ORION and ALPHA or disposable authorized test VMs, ideally one without Python installed. Launch GUI in demo, test all seven tabs, search/Clear, synthetic comparison, privacy default, full-export confirmation, both HTML/JSON export types, offline CLI stdout and validation. Close and repeat from paths with spaces. Keep all outputs private.
   - With privacy-minimized export still enabled, decline **Save comparison baseline** and verify no file is created. Accept the warning, save the default full JSON in a private location, then compare it after refreshing. Verify the checkbox remains enabled. Attempt comparison with privacy-summary JSON and comparison-export JSON; both must be rejected with actionable instructions. Confirm the previous full JSON is not overwritten.
3. Confirm real local collectors work without elevation or extra console windows on an authorized test workstation. Compare same-snapshot reports with v1.1.1; no real baseline in CI or public artifacts. The portable build now resolves Windows PowerShell from the OS system directory and temporarily resets PyInstaller's DLL search path while starting external collectors; synthetic tests cover restoration, failure, timeout, and PATH cleanup. See https://pyinstaller.org/en/stable/common-issues-and-pitfalls.html#launching-external-programs-from-the-frozen-application. Live and GUI acceptance passed on the preceding UX prototype in key workflows; the versioned candidate needs its own final acceptance.
4. Confirm no unintended outbound connections or setting changes. Verify artifact checksums, dependencies, bundled license notices, and distribution/AV review; choose signing strategy. The dependency freeze is a record, not a fully reproducible lock.
5. Candidate version and release notes are prepared. Only after final candidate acceptance, redistribution/license-notice and code-signing/distribution review, and Hassan's explicit release approval, publish immutable checksummed assets. Keep a source distribution alongside portable binaries. Do not change or replace v1.1.1.

The CI workflow constructs short-lived development artifacts from synthetic data only; it does not publish a GitHub release or tag.

Reference: https://pyinstaller.org/en/stable/operating-mode.html
