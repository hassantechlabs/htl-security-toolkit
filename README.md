# Hassan Tech Labs | Security Toolkit v1.0

**Status:** Windows preview, pending live hardware validation. Original local endpoint baseline and network diagnostics tool. No administrative elevation, installer, cloud account, package installation, outbound network calls, telemetry, or changes to security settings are required.

## Quick start (Windows lab PC)

Requirements: Windows 10/11 with Windows PowerShell, Python 3.10+ (including Tkinter). Extract the ZIP to a folder you trust, review the source, then double-click `Launch-HTL.cmd`. Alternatively:

```powershell
py -3 .\htl_security_toolkit.py
```

The interface runs a baseline automatically. Run it again using **Run baseline**. Export a local HTML or JSON report using **Export report**.

### Preview with synthetic data

```powershell
py -3 .\htl_security_toolkit.py --demo
```

The synthetic demo uses illustrative data, including a deliberately disabled firewall profile. It never queries your Windows machine.

### Headless report

```powershell
py -3 .\htl_security_toolkit.py --scan --output .\HTL-Report.html
py -3 .\htl_security_toolkit.py --scan --output .\HTL-Report.json
```

## What is collected

| Module | Local data |
|---|---|
| System | OS, build, model, memory, uptime, local disk capacity |
| Network | Active interface names, IPv4, gateway, DNS configuration |
| TCP | Connection-state counts only, no remote addresses or payloads |
| Security | Firewall profile status, Microsoft Defender status and signature age, registered antivirus product names |
| Startup | Startup entry names and locations; command lines omitted |
| Processes | 35 most frequent process names and instance counts |

The program uses read-only PowerShell/CIM queries in parallel, with 35-second per-query timeouts. Missing or blocked queries remain **Unavailable**. It does not bypass access controls or request administrator privileges.

## Interpreting results

- **OK:** Only the specific reported check met its narrow rule; does not establish device security.
- **Review:** A disabled firewall/Defender feature, stale Defender signatures (over 7 days), or low free space (under 10%). These are initial heuristic thresholds, not policy compliance rules.
- **Unknown:** A status was unavailable or ambiguous. A disabled Defender feature may be expected with another antivirus or organizational management.
- Startup, process and network inventories are informational. Nothing is labeled malware merely because it appears in an inventory.
- No malware, spyware, forensic compromise or intrusion detection capability is claimed.
- Reports can include local network settings, device models and startup paths. Keep them private or redact before sharing.

## Test plan

Run on a personally owned lab machine, not a production-managed endpoint, before wider release:

1. Start in demo mode; confirm the demo banner and review finding.
2. Run a real scan without elevation; allow up to roughly 70 seconds depending on queries.
3. Compare OS and uptime with Task Manager, local network configuration with `ipconfig`, and security status with Windows Security.
4. Confirm each missing query shows **Unavailable**, not a false OK.
5. Export HTML and JSON; verify both are local and open correctly.
6. Close and relaunch the application. Confirm settings have not been changed.
7. Validate on at least two Windows installations before publishing.

Automated tests (synthetic fixtures; no host scan):

```powershell
py -3 -m unittest discover -v
```

## Roadmap

- v1.1: benchmark & validate on two authorized Windows lab PCs; improve diagnostics and report redaction.
- v1.2: add opt-in connectivity checks and process details with clear privacy controls.
- v2: native cross-platform collectors for Linux and macOS.

This is a private pre-release for Hassan Tech Labs testing. Public release has not been authorized. Choose the open-source license and review publication content before releasing.

## Repository preparation

- [Acceptance checklist](docs/ACCEPTANCE-TEST.md) (including the first-device test record).
- [GitHub setup](docs/GITHUB-SETUP.md) and pending license decision.
- [Security and privacy](SECURITY.md), [contribution guidelines](CONTRIBUTING.md), and [changelog](CHANGELOG.md).
- Run `python validate_reports.py path/to/report.json --html path/to/report.html` to check a matched export pair without displaying endpoint data.
- Git ignores common report formats and snapshots. Still review every staged file; ignore rules do not protect a file already tracked or deliberately force-added.

The application behavior is unchanged from the tested v1.0 prototype; only trailing whitespace was cleaned from the source. The additional validator and repository configuration are part of the GitHub-ready private preview.
