# Hassan Tech Labs | Security Toolkit v1.0

**Version 1.0 | MIT License.** A local, read-only Windows endpoint configuration baseline and network inventory tool. This is not a malware scanner, an EDR product, a vulnerability scanner, a forensic toolkit, or a security certification.

## Quick start

Requirements: Windows 10/11, Windows PowerShell, and Python 3.10+ with Tkinter. Use a trusted Python and Windows PowerShell installation. Extract the source ZIP into a folder you trust and review it before running. No installer, third-party Python package, administrator elevation, cloud account, telemetry, or application-initiated network calls are required.

1. Double-click `Launch-HTL.cmd`, or run:

   ```powershell
   py -3 .\htl_security_toolkit.py
   ```

2. The overview and five detail tabs automatically populate from a baseline scan. Use **Run baseline** to refresh.
3. Use **Export report** to save HTML or JSON locally. Keep real reports private. Export both formats from the same baseline without running another scan between exports if you want to compare them.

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

The validator checks report structure, findings, and matching rendered rows; it does not verify real-world security.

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

Actual reports may include device models, internal network settings and startup locations. Export privately; never attach raw reports to public GitHub issues or social media. Report bugs using demo mode or sanitized fixtures. The toolkit is a Python source distribution, not a signed Windows executable or installer. Live collection is Windows-only; Linux and macOS are not supported for live collection.

## Validation

- Synthetic unit tests and automated CI cover Python 3.10/3.13 on Windows and Ubuntu.
- Two Windows workstations have passed functional GUI and report generation tests; the second also passed all ten local unit tests, baseline refresh, matched HTML/JSON validation and independent Windows field comparisons.
- Synthetic CI and report validation do not establish live endpoint security, accuracy of every collector, or universal Windows compatibility. See the [acceptance checklist](docs/ACCEPTANCE-TEST.md) for the recorded evidence and release checks.

Run the tests locally with:

```powershell
py -3 -m unittest discover -v
```

See [security and privacy](SECURITY.md), [contributing](CONTRIBUTING.md), and [changelog](CHANGELOG.md).

## License

Distributed under the [MIT License](LICENSE). The software is provided as-is, without warranty. No third-party Python packages are required.

## Roadmap

- v1.1: improved diagnostics and report redaction.
- v1.2: opt-in connectivity checks and process details with privacy controls.
- v2: explore native Linux and macOS collectors.
