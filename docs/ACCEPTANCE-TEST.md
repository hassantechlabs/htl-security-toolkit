# HTL Security Toolkit v1.0 | Acceptance test

## Test environment

- Device: personally owned Windows lab PC. Avoid production-managed systems without authorization.
- Windows version/build and Python version: record privately.
- Date: record at time of test.
- No elevation required.

## Test record

| ID | Test | Expected result | First lab device | Second device |
|---|---|---|---|---|
| UI-01 | Launch with --demo | Clearly labeled demo; eight sections and deliberate public firewall review | Pass (observed) | Pending |
| UI-02 | Launch live | Eight sections, or unavailable sections clearly identified; no crash | Pass (observed 8/8) | Pending |
| UI-03 | System tab | OS, build, RAM, uptime and disk capacity | Pass (visual confirmation by tester) | Pending |
| UI-04 | Network tab | Adapters and TCP state counts; no remote addresses in TCP inventory | Pass (visual confirmation by tester) | Pending |
| UI-05 | Security tab | Defender, firewall profiles and registered antivirus inventory | Pass (visual confirmation by tester) | Pending |
| UI-06 | Startup tab | Names and locations or explicit none reported/unavailable | Pass (visual confirmation by tester) | Pending |
| UI-07 | Processes tab | Names and positive instance counts or explicit none reported/unavailable | Pass (visual confirmation by tester) | Pending |
| UI-08 | Run baseline again | UI remains responsive; results and timestamp refresh | Pending | Pending |
| EXP-01 | Export HTML | Locally opens; version, timestamp, mode, findings and all sections visible | Pass (HTML opened; all sections present) | Pending |
| EXP-02 | Export JSON | Valid JSON; every expected section and findings present | Pass (validated) | Pending |
| EXP-03 | Match report pair | Validator passes for HTML and JSON from the same scan | Pass (all rows and findings matched) | Pending |
| PRIV-01 | Review reports and staged files | Local report stays private; no device data included in repository | Pass (remote file list verified; no raw diagnostic reports) | Pending |
| TEST-01 | Unit tests | All tests pass | Not yet confirmed on this device | Pending |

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
- [ ] Same tests complete on a second authorized Windows device.
- [x] Initial automated CI workflow successful on the remote repository (four Windows/Ubuntu jobs; synthetic tests).
- [x] Initial remote tracked file list reviewed; no raw reports, credentials, or screenshots included. Recheck before public release.
- [ ] Maintainer has approved a license and public release.
- [ ] Public-facing README and release description use accurate claims and limitations.
