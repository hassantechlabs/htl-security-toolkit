# HTL Security Toolkit v1.2 RC4

**Unsigned development candidate. Evaluation only; not a public release.** This candidate preserves the v1.2 application/report sources, rebuilding the portable Windows x64 executables with standard CPython 3.14.11 and PyInstaller 6.22.3. The application displays 1.2. Do not bypass security warnings, script policy, or organizational policy.

## Verify before testing

Compare the archive checksum against the maintainer's trusted record and verify each EXE against SHA256SUMS.txt. The development artifact is unsigned; a separately signed candidate must have a valid Authenticode signature and trusted timestamp for all three EXEs, with the expected publisher. Signing establishes identity and integrity, not absence of vulnerabilities.

Run the documented synthetic CLI checks or `Test-Portable.ps1 -BuildDirectory .` if permitted. Launch the GUI with --demo for synthetic testing. Use authorized local systems only for real collectors. Full baseline files contain sensitive endpoint details; never distribute them. Privacy summaries are not anonymous.

## Runtime and license evidence

- LICENSE governs HTL-authored code.
- THIRD-PARTY-NOTICES.md and third-party-licenses/ preserve the original notices and provenance; final redistribution review remains required.
- build-runtime.json and build-dependencies.txt describe the installed build components.
- bundled-inventory.json identifies actual archive members, member hashes and PYZ module names.
- SBOM-unsigned.cdx.json describes observed redistributed components and unsigned whole-file hashes. build-sbom.cdx.json describes the separate build environment. Both explicitly mark incomplete relationships. Neither is a vulnerability scan.
- After signing the original verified binaries, run Finalize-Signed-SBOM.ps1 only if permitted, then verify all three signatures and timestamps with SignTool; it preserves the unsigned evidence and creates SBOM.cdx.json plus the new SHA256SUMS.txt. This does not replace independent acceptance or distribution review.

See V1.2-ACCEPTANCE-PLAN.md and V1.2-RELEASE-NOTES.md. Public release requires explicit maintainer approval.


## RC4 runtime provenance

The build selects and checks both Microsoft VC145 x64 runtime DLLs from the Visual Studio Community 2026 release redistribution directory. The embedded DLL hashes must match the original, validly signed files. Windows 10/11 supplies the UCRT and API sets rather than bundling them. This is evidence of provenance, not a determination of legal compliance. Review the applicable Microsoft and CPython Windows-distribution terms and recipient acceptance requirements before public binary distribution.
