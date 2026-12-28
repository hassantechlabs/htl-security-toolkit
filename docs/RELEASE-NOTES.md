# HTL Security Toolkit v1.0 — release notes draft

HTL Security Toolkit is a local Windows baseline review utility from Hassan Tech Labs. It helps users inspect eight categories of system and network configuration, review limited rule-based findings, and export a local snapshot as HTML or JSON.

## What's included

- Six-tab Windows desktop interface.
- Read-only local data collectors for system health, network configuration, TCP state counts, firewall profiles, Microsoft Defender, registered antivirus, startup entries and processes.
- Clearly labeled synthetic demo mode and headless CLI.
- HTML and JSON reporting and a report-pair validator.
- Unit tests, documentation and privacy guidance.

## System requirements

Windows 10/11; Python 3.10+ with Tkinter; Windows PowerShell. No third-party Python packages are needed. This is a source ZIP, not an installer or signed Windows executable.

## Important limitations

This utility is a configuration snapshot, not a malware scanner or a security certification. Findings are narrow heuristics; use your own judgment and organizational policy. Unavailable queries can occur because of access restrictions or missing features. Do not share live reports publicly.

## Installation

Extract the archive to a trusted local folder. Review the included source, then run `Launch-HTL.cmd` or `py -3 .\htl_security_toolkit.py`. Add `--demo` to explore synthetic data only.

## Release status

Draft: publish only after the maintainer confirms final acceptance results, license, security reporting channel, package/checksum, and publication approval.
