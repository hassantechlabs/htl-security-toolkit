# Changelog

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

No runtime version changes were made during the documentation and packaging review.
