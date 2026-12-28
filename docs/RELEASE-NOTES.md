# HTL Security Toolkit v1.0

HTL Security Toolkit is a local Windows baseline review utility from Hassan Tech Labs. It helps users inspect eight categories of system and network configuration, review limited rule-based findings, and export a local snapshot as HTML or JSON.

## What's included

- Six-tab Windows desktop interface.
- Read-only local data collectors for system health, network configuration, TCP state counts, firewall profiles, Microsoft Defender, registered antivirus, startup entries and processes.
- Clearly labeled synthetic demo mode and headless CLI.
- HTML and JSON reporting and a report-pair validator.
- Ten automated unit tests, documentation, privacy guidance, and the MIT License.

## System requirements

Windows 10/11; Python 3.10+ with Tkinter; Windows PowerShell. No third-party Python packages are needed. This is a source ZIP, not an installer or signed Windows executable.

## Important limitations

This utility is a configuration snapshot, not a malware scanner or a security certification. Findings are narrow heuristics; use your own judgment and organizational policy. Unavailable queries can occur because of access restrictions or missing features. Do not share live reports publicly.

## Installation

Extract the archive to a trusted local folder. Review the included source, then run `Launch-HTL.cmd` or `py -3 .\htl_security_toolkit.py`. Add `--demo` to explore synthetic data only.

## License and verification

MIT License; see [LICENSE](../LICENSE). The source archive is distributed with a SHA-256 checksum. Verify the archive before extraction. This is not a signed executable or installer.

## Validation

Two Windows workstations completed functional GUI and report testing. The second also passed all ten unit tests, matched local report validation, baseline refresh and independent Windows field comparisons. Automated tests passed on Windows and Ubuntu for Python 3.10 and 3.13. These tests do not establish that the toolkit is secure or that all Windows configurations are supported.
