# Changelog

## 1.2 (RC3, not published)

- RC3 updates the embedded Windows Python runtime to 3.14.11 and the pinned PyInstaller build tool to 6.22.3. Capture installed license notices, actual embedded archive inventories, observed runtime versions, and separate CycloneDX 1.6 runtime/build inventories. Finalize signed whole-file SBOM hashes after authorized signing; redistribution review and renewed acceptance remain required.

- Add a dedicated full JSON comparison-baseline save action with explicit privacy confirmation, a suggested local reports directory, JSON-only output and protection against overwriting the selected earlier baseline.
- Explain how to recover from selecting privacy-summary or comparison-report JSON, unsupported raw formats, unreadable JSON or mismatched demo/local modes.
- Preserve privacy-minimized sharing as the default, full-report compatibility, and existing comparison schema. Add synthetic regression and GUI acceptance coverage.
- Prepare portable Windows x64 GUI, CLI and validator using a pinned PyInstaller build tool; resolve Windows PowerShell via the OS system directory and restore frozen-runtime DLL search state around subprocess launches.
- Set application and full-report markers to 1.2 while retaining compatibility with earlier full reports and schema 1 privacy exports. No collector or finding threshold changes.
- Expand packaged acceptance to verify the exact version, previous report compatibility and distinct rejection errors. Unsigned candidate requires final manual and distribution review before stable publication.

## 1.1.1

- Centralize GUI and CLI privacy exports in `export_report(..., redact=True)` and reject malformed privacy payloads before writing either format.
- Add offline conversion of saved full baselines via `--redact-from`, with input overwrite protection.
- Add strict `validate_reports.py --privacy` support for v1.1 schema 1 summary and comparison JSON and matching canonical HTML; reject hidden content, extra fields and duplicate keys.
- Remove exact timestamps from suggested GUI privacy export and comparison filenames.
- Extend synthetic unit, CI and optional GUI acceptance coverage. Full-report content apart from the version marker, collectors, finding rules and comparison schema are unchanged.
- Update the runtime version and recognize full v1.0, v1.1-dev, v1.1 and v1.1.1 report versions in the validator and report tools.

## 1.1

- Add default privacy-minimized GUI exports and opt-in headless `--redact` HTML/JSON summaries.
- Add local-only comparison of earlier and current full JSON baselines, reporting controlled security-check and collector-availability changes.
- Reject demo/local mixing and protect comparison input reports from overwrite; retain unknown values and do not infer security regressions.
- Retain raw v1.0 and v1.1-dev report compatibility; isolate synthetic demo snapshots from each other.
- Add findings filtering and search, a full selected-finding explanation, and a GUI comparison export.
- Disable report/comparison export during collection and clear stale comparisons after a successful refresh.
- Make the export button label reflect the active privacy/full mode; distinguish summary/comparison files and missing or unreadable files in the validator.
- Add thirteen synthetic regression tests, including sensitive-data fixtures, filtering, validator errors, and preview-to-release report compatibility (23 total).
- Add an opt-in synthetic desktop acceptance harness; functional preview testing passed on two Windows workstations. See the acceptance record for limitations.

## 1.0

- Original Python/Tkinter desktop interface and eight read-only Windows PowerShell data collectors.
- Six GUI tabs: Overview, System, Network, Security, Startup, Processes.
- Narrow rule-based review findings with explicit unavailable and unknown states.
- Local HTML and JSON exports, synthetic demo mode, and a headless CLI.
- Privacy-preserving report-pair validator; ten automated unit tests.
- CI testing on Windows and Ubuntu with Python 3.10 and 3.13.
- Functional testing on two Windows workstations; matched live HTML/JSON report validation on the second device, including confirmed baseline refresh and Windows field comparisons.
- Source distribution requiring Python 3.10+ with Tkinter and Windows PowerShell.
- No telemetry, network probes, auto-remediation, privilege escalation, or malware-detection claims.

- MIT license approved by the maintainer and included in the source distribution.

The v1.0 documentation and packaging review made no runtime version changes.
