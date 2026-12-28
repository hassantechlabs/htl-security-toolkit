# Changelog

## 1.0 - private preview

- Original Python/Tkinter desktop interface with PowerShell read-only data collectors.
- Eight data sections covering system health, network configuration, TCP states, firewall profiles, Microsoft Defender, registered antivirus, startup inventory and process inventory.
- Local HTML and JSON exports; synthetic demo mode; headless CLI mode.
- Narrow rule-based review findings and explicit unavailable-data handling.
- Six initial automated tests passed.
- First Windows GUI demo and live baseline completed on the first authorized Windows lab PC: all eight sections returned data; eleven checks reported OK, with no review or unknown results.

### Repository preparation (unreleased)

- Added a private acceptance-test checklist, report-pair validator and four additional tests (10 local unit tests passed).
- Added test workflow, contribution and security guidance, issue templates, changelog, and report exclusion rules.
- Live HTML and JSON report-pair consistency validated; individual GUI tabs and second-device testing remain pending.
- Public release and license selection remain pending.
