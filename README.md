# Hassan Tech Labs | Security Toolkit v1.2

**Version 1.2 | MIT-licensed HTL source.** See the [GitHub releases](https://github.com/hassantechlabs/htl-security-toolkit/releases) for published versions and release assets. A development-branch checkout is not a published release.

A local, read-only Windows endpoint configuration baseline and network inventory tool. This is not a malware scanner, an EDR product, a vulnerability scanner, a forensic toolkit, or a security certification.

## Latest release: v1.2

[**View HTL Security Toolkit v1.2 (MIT-licensed source)**](https://github.com/hassantechlabs/htl-security-toolkit/releases/tag/v1.2)

The public release provides the HTL project source and documentation under the [MIT License](LICENSE). It does not include a downloadable Windows executable or installer.

### Digital code signing and release verification

- The private Windows x64 v1.2 RC4 acceptance build includes three executables (GUI, CLI and report validator), all digitally signed using Microsoft Artifact Signing and timestamped.
- Authenticode signatures, publisher identity, timestamps, file hashes and the signed software bill of materials (SBOM) were verified. The maintainer completed regression and live baseline acceptance on two authorized Windows workstations.
- Public binary distribution remains pending final third-party runtime redistribution and licensing review. The MIT license applies to the HTL project source; it does not grant rights to redistribute third-party runtime components.
- Signing and acceptance testing support publisher and integrity verification, but are not an independent security audit, a guarantee of safety or Microsoft endorsement.

## Quick start

### Portable Windows x64 (release candidate)

The private RC4 acceptance kit contains the standalone GUI (`HTL-Security-Toolkit.exe`), CLI (`HTL-Security-Toolkit-CLI.exe`) and validator (`HTL-Validate-Reports.exe`). It has a bundled Python runtime; Windows PowerShell is required for local collection. All three RC4 executables were code-signed and timestamped and passed signature verification. The public GitHub release is source-only. See [portable packaging](packaging/README.md) for development context and the [v1.2 release notes](docs/V1.2-RELEASE-NOTES.md) for acceptance status. Do not bypass security warnings or policy.

### Python source distribution

Requirements: Windows 10/11, Windows PowerShell, and Python 3.10+ with Tkinter. Use a trusted Python and Windows PowerShell installation. Extract the source ZIP into a folder you trust and review it before running. No installer, third-party Python package, administrator elevation, cloud account, telemetry, or application-initiated network calls are required.

1. Double-click `Launch-HTL.cmd`, or run:

   ```powershell
   py -3 .\htl_security_toolkit.py
   ```

2. The overview and five detail tabs automatically populate from a baseline scan. Use **Run baseline** to refresh. Filter Overview findings by status or search their check names and descriptions; select a finding to view its full explanation. Filtering affects the display only, not reports.
3. The **Privacy-minimized export** switch defaults to on. **Export privacy summary** saves a limited HTML or JSON summary. Deselect the switch; the button changes to **Export full report**. Confirm the privacy warning to export a full local report. Keep full reports private.
4. Select **Save comparison baseline** after a scan and confirm the full-report privacy warning. It saves a full JSON file (suggested name `HTL-Full-Baseline-YYYYMMDD-HHMMSS.json`), defaulting to `%LOCALAPPDATA%\HassanTechLabs\SecurityToolkit\Baselines`. You can choose another writable private location. Your privacy-minimized export preference remains unchanged. Keep full files private and avoid shared or synchronized folders.
5. Run another baseline, then select **Compare earlier JSON** and choose the earlier full JSON report from the same authorized workstation and mode. A privacy summary or exported comparison JSON is not a full baseline; use **Save comparison baseline** or an existing full JSON instead. The app explains this if the wrong file type is selected. The Comparison tab distinguishes changes from collector/field availability changes. Select **Export comparison** in the Comparison tab to save HTML or JSON. The toolkit does not verify workstation identity or classify changes as improvements or regressions. A fresh successful scan clears the previous comparison.

### Synthetic demo (no endpoint queries)

```powershell
py -3 .\htl_security_toolkit.py --demo
```

Demo mode uses illustrative data, including a deliberately disabled public firewall profile. The warning is intentional, not a finding on your computer.

### Headless reporting

```powershell
py -3 .\htl_security_toolkit.py --scan --output .\HTL-Report.html
py -3 .\htl_security_toolkit.py --scan --output .\HTL-Report.json
```

Each command performs an independent scan. To validate a matched HTML/JSON pair, export both formats from the same GUI snapshot.

```powershell
py -3 .\validate_reports.py "path\to\report.json" --html "path\to\report.html"
```

The validator checks report structure, findings, and matching rendered rows; it does not verify real-world security. The default validator accepts full v1.0, v1.1-dev, v1.1, v1.1.1 and v1.2 reports. Use the separate `--privacy` mode for privacy summaries and comparisons. For a matched full pair, turn privacy-minimized export off, confirm the button reads **Export full report**, and save both formats from the same snapshot. The validator identifies mistakenly selected report types and missing JSON or HTML files without printing endpoint values.

### Privacy-minimized reporting (new in v1.1)

```powershell
py -3 .\htl_security_toolkit.py --demo --scan --redact --output .\HTL-Share-Summary.json
py -3 .\htl_security_toolkit.py --demo --scan --redact --output .\HTL-Share-Summary.html
```

Omit `--demo` only on a Windows workstation you own or are authorized to inspect. Without `--redact`, existing CLI full-report behavior is unchanged.

The summary uses a **fixed allowlist** of collection statuses and security check categories: firewall enablement, Defender enablement and signature age bucket, and low disk free space category. It intentionally omits arbitrary text, exact timestamps, device and adapter names, IP/gateway/DNS values, disk IDs and capacities, startup paths/names, process names, and raw error messages. The summary retains security posture and therefore is still sensitive. It is not guaranteed anonymous or automatically safe to publish. Review it before sharing; synthetic demo output remains the preferred public example.

#### Offline redaction and validation (v1.1.1)

Convert an existing full JSON baseline without running the Windows collectors:

```powershell
py -3 .\htl_security_toolkit.py --redact-from .\private-baseline.json --output .\HTL-Share-Summary.json
py -3 .\htl_security_toolkit.py --redact-from .\private-baseline.json --output .\HTL-Share-Summary.html
py -3 .\validate_reports.py .\HTL-Share-Summary.json --html .\HTL-Share-Summary.html --privacy
```

Omit `--output` to print the privacy JSON to stdout. Offline conversion accepts full v1.0,
v1.1-dev, v1.1, v1.1.1 and v1.2 JSON files up to 8 MiB and refuses to overwrite the source baseline
(including links to the same file). Do not combine `--redact-from` with scanning or comparison flags.
The GUI still defaults to privacy mode and requires confirmation for full exports;
suggested privacy/comparison filenames no longer include timestamps.

`--privacy` checks the existing schema version 1, rejecting unexpected keys, uncontrolled
values, duplicate JSON keys, inconsistent rows and noncanonical HTML (including hidden
markup). It supports standalone JSON or a JSON/HTML pair for either a privacy summary
or a comparison. Both files are limited to 8 MiB for this mode. It verifies structural
allowlisting and exact rendered content, not the accuracy of a source scan, the identity
of the workstation or proof of anonymity. A privacy summary retains controlled statuses
and availability, not full finding text, drive-level details, inventory, or exact timestamps.
It cannot replace the original private baseline for detailed troubleshooting. Older toolkit versions may reject reports labeled 1.2; use the current validator for older and current exports.

### Baseline comparison (new in v1.1)

Keep two raw JSON files privately, collected at different times on the **same** workstation:

```powershell
py -3 .\htl_security_toolkit.py --compare .\earlier.json .\current.json --output .\HTL-Comparison.html
```

Use a `.json` output or omit `--output` to get structured results. Comparison reads local files only and never collects, executes embedded commands, sends network requests, or modifies settings. It compares the controlled summary's checks and collector availability, not all raw inventory or exact numerical metrics. It rejects mixing demo/local modes, treats unavailable fields as unknown, and protects the input filenames against overwrite. File size is limited to 8 MiB per input. Workstation identity, chronology, and actual security impact must be verified by the operator. See [v1.1 acceptance plan](docs/V1.1-ACCEPTANCE-PLAN.md).

## What is collected

| Data section | Local information |
|---|---|
| System | OS, build, architecture, model, memory, uptime and disk capacity |
| Network | Interface names, IPv4, gateway and DNS configuration |
| TCP | Connection-state counts; no remote addresses or payloads |
| Firewall | Profile enablement and default inbound action |
| Microsoft Defender | Antivirus, real-time and behavior-monitor status, signature age and mode |
| Registered antivirus | Registered product names |
| Startup | Entry names and locations; command lines omitted |
| Processes | Up to 35 frequent process names and instance counts |

Read-only PowerShell/CIM queries run in parallel with a 35-second timeout per query. Missing or blocked results are marked **Unavailable**. No access-control bypass or auto-remediation is implemented.

## Interpreting findings

- **OK:** A specific reported value met a narrow rule. This does not mean your device is secure.
- **Review:** A reported firewall/Defender feature is disabled, signatures are older than seven days, or disk free space is under 10%. These are initial heuristic thresholds, not organizational policy or compliance requirements.
- **Unknown:** A value was missing, unavailable, or ambiguous. Defender may be disabled intentionally when another antivirus or organizational policy manages protection.
- Network, startup, and process inventories are informational; they are not malware classifications.

An organization may restrict some queries. Do not change settings or bypass access controls to make a scan pass. Use only on systems you own or are authorized to inspect.

## Privacy and limitations

Actual reports may include device models, internal network settings and startup locations. Export privately; never attach raw reports to public GitHub issues or social media. Report bugs using demo mode or sanitized fixtures. The published toolkit is available as MIT-licensed Python source. Signed Windows x64 RC4 executables were tested privately; public binary distribution remains pending final licensing review. Live collection is Windows-only; Linux and macOS are not supported for live collection.

## Validation

- Synthetic unit tests and automated CI cover Python 3.10/3.13 on Windows and Ubuntu.
- For the stable v1.0 release, two Windows workstations passed functional GUI and report generation tests; the second also passed all ten local unit tests, baseline refresh, matched HTML/JSON validation and independent Windows field comparisons.
- Synthetic CI and report validation do not establish live endpoint security, accuracy of every collector, or universal Windows compatibility. See the [acceptance checklist](docs/ACCEPTANCE-TEST.md) for the recorded evidence and release checks.

Run the tests locally with:

```powershell
py -3 -m unittest discover -v
```

For v1.2, see the [candidate acceptance plan](docs/V1.2-ACCEPTANCE-PLAN.md).

For v1.1.1, see the [release notes](docs/V1.1.1-RELEASE-NOTES.md) and [acceptance record](docs/V1.1.1-ACCEPTANCE-RESULTS.md).

For v1.1 testing, follow the [v1.1 acceptance plan](docs/V1.1-ACCEPTANCE-PLAN.md). See the [v1.1 acceptance record](docs/V1.1-ACCEPTANCE-RESULTS.md) for the scope and limits of functional testing.

See [security and privacy](SECURITY.md), [contributing](CONTRIBUTING.md), and [changelog](CHANGELOG.md).

## License

Distributed under the [MIT License](LICENSE). The software is provided as-is, without warranty. No third-party Python packages are required.

## Roadmap

- v1.1: privacy-minimized reporting, baseline comparison/export and findings filtering.
- v1.1.1: offline redaction, strict privacy export validation and filename minimization.
- v1.2: portable Windows x64 candidate, explicit full comparison baseline save, actionable comparison errors, and backwards-compatible validation. Active connectivity probes belong in the separate [HTL Network Diagnostics project](https://github.com/hassantechlabs/htl-network-diagnostics).
- v2: explore native Linux and macOS collectors.
