# HTL Security Toolkit v1.0 | Acceptance test

## Test environment

- Device: personally owned Windows lab PC. Avoid production-managed systems without authorization.
- Windows version/build and Python version: record privately.
- Date: record at time of test.
- No elevation required.

## Test record

| ID | Test | Expected result | First lab device | Second device |
|---|---|---|---|---|
| UI-01 | Launch with --demo | Clearly labeled demo; eight sections and deliberate public firewall review | Pass (observed) | Pass (observed screenshot: demo, 8/8 sections, intended warning) |
| UI-02 | Launch live | Eight sections, or unavailable sections clearly identified; no crash | Pass (observed 8/8) | Pass (tester confirmed live operation; validator reported local mode, 8/8 sections) |
| UI-03 | System tab | OS, build, RAM, uptime and disk capacity | Pass (visual confirmation by tester) | Pass (tester confirmed tab and independent Windows field checks) |
| UI-04 | Network tab | Adapters and TCP state counts; no remote addresses in TCP inventory | Pass (visual confirmation by tester) | Pass (tester confirmed tab and independent Windows field checks) |
| UI-05 | Security tab | Defender, firewall profiles and registered antivirus inventory | Pass (visual confirmation by tester) | Pass (tester confirmed tab and independent Windows field checks) |
| UI-06 | Startup tab | Names and locations or explicit none reported/unavailable | Pass (visual confirmation by tester) | Pass (tester reported tab functional) |
| UI-07 | Processes tab | Names and positive instance counts or explicit none reported/unavailable | Pass (visual confirmation by tester) | Pass (tester reported tab functional) |
| UI-08 | Run baseline again | UI remains responsive; results and timestamp refresh | Pending | Pass (tester confirmed baseline refresh and timestamp change) |
| EXP-01 | Export HTML | Locally opens; version, timestamp, mode, findings and all sections visible | Pass (HTML opened; all sections present) | Pass (tester confirmed browser opening; validator verified rendered rows) |
| EXP-02 | Export JSON | Valid JSON; every expected section and findings present | Pass (validated) | Pass (validator verified complete JSON structure and findings) |
| EXP-03 | Match report pair | Validator passes for HTML and JSON from the same scan | Pass (all rows and findings matched) | Pass (validator confirmed same scan and all rendered rows) |
| PRIV-01 | Review reports and staged files | Local report stays private; no device data included in repository | Pass (remote file list verified; no raw diagnostic reports) | Pass (reports stay local; sanitized validator summary only; tracked source/history review completed) |
| TEST-01 | Unit tests | All tests pass | Not yet confirmed on this device | Pass (10/10, Python 3.13.17) |

### Second-device test evidence (2026-12-28)

- Windows workstation: tester-reported second device; Python 3.13.17 and Tkinter verified. No endpoint identifiers or raw reports included.
- Synthetic test suite: 10 tests passed; no failures. Demo launched with the intentional review finding.
- Live GUI: tester confirmed all tabs work and reports generate. Local validator returned PASS for JSON structure/findings and HTML/JSON consistency, with 8/8 sections.
- Tester subsequently confirmed authorization, baseline refresh and timestamp update, HTML opening, and independent system, network and security field comparisons. Report consistency is not a security assessment.

### Instructions

1. Launch the existing application. Validate each tab; compare key fields with Windows Task Manager, Windows Security and local network configuration. A legitimate unavailable status should be verified and documented, not represented as a passed scan.
2. Export the current snapshot twice, once as HTML and once as JSON. Do not run another baseline between the exports. Keep both files in a local folder outside the planned Git repository.
3. In the GitHub-ready source folder, run the privacy-preserving export validator. Update file paths to match your saved filenames.
   ```powershell
   python .\validate_reports.py "C:\Scripts\HTL-Reports\Lab-HTL-Baseline.json" --html "C:\Scripts\HTL-Reports\Lab-HTL-Baseline.html"
   ```
   The validator prints only status, count summaries, and mismatch reasons. It does not print device names, addresses, or record values, and makes no network requests.
4. Run tests with `python -m unittest discover -v`.
5. Compare outputs against the source values in the UI. The validator confirms structural and rendering consistency; it does not independently establish that the collector reported correct real-world values.
6. Record only sanitized acceptance results. Do not upload raw reports.

## Release gates

- [x] First-device individual tab and report tests complete (tester confirmed five tabs; report consistency validated).
- [x] Second-device functional GUI, synthetic unit tests, and matched report validation recorded.
- [x] Second-device authorization and final acceptance checks confirmed by tester (refresh timestamp, independent field comparison, HTML opening).
- [x] Initial automated CI workflow successful on the remote repository (four Windows/Ubuntu jobs; synthetic tests).
- [x] Initial remote tracked file list reviewed; no raw reports, credentials, or screenshots included. Recheck before public release.
- [x] Maintainer approved MIT license and the right to distribute the original toolkit source (2026-12-28).
- [x] Release-candidate README and release notes prepared with requirements and limitations.
- [x] Candidate documentation commit CI successful (four matrix jobs; synthetic tests).
- [x] Candidate source archive smoke tested (ten unit tests passed after extraction; no raw reports included).
- [ ] Verify commit-author and committer metadata privacy before visibility changes.
- [ ] Enable private vulnerability reporting at public launch (GitHub availability is limited to public repositories).
- [x] Apply approved MIT license to source and documentation.
- [ ] Verify final source ZIP, SHA-256 checksum and final candidate CI.
- [ ] Obtain explicit maintainer approval to publish.
