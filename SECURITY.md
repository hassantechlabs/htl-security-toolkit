# Security and privacy

HTL Security Toolkit performs local, read-only, individual-system baseline configuration checks and inventory. It is not an endpoint detection and response system, malware scanner, vulnerability scanner, forensic toolkit, or compliance certification.

- Run only on systems you own or have authorization to inspect.
- Use a trusted Python installation, Windows PowerShell installation and extraction folder.
- No administrator elevation is requested; access or feature errors remain unavailable.
- No application-initiated network probes, remote collection, or telemetry are implemented.
- Full reports may include internal addresses, DNS servers, device models, and startup locations. Keep them private. Do not attach actual reports to GitHub issues or pull requests.
- The v1.1 privacy-minimized summary omits raw identifiers, inventories, timestamps and free-text values by projecting controlled statuses. It still describes endpoint security posture and is not assured to be anonymous. Review before sharing. Prefer synthetic fixtures for public reports.
- Starting in v1.1.1, use `validate_reports.py --privacy` to check the allowlisted schema and canonical HTML, including hidden content. A passing validation is not permission to publish real security posture. Offline redaction never modifies the input baseline.
- Save comparison baseline explicitly warns before saving a full JSON file; the default privacy-minimized export remains checked. Keep full baselines in a private, non-shared location. Portable candidate executables are unsigned; only run trusted artifacts on authorized systems, and do not bypass security warnings or policy.
- Baseline comparison reads two local full JSON reports, does not verify which workstation produced them, and reports only controlled field differences. Never treat a change or missing collector as evidence of an attack, compromise or improvement.
- Reproduce ordinary bugs using `--demo` or sanitized synthetic fixtures whenever possible.
- Report security-sensitive concerns privately through the repository's **Security and quality → Advisories → Report a vulnerability** option when available. If that option is not enabled, contact the maintainer privately or ask for a private reporting channel without posting vulnerability details. Never post exploit details, real reports, credentials, or private data in public issues.

There has not been an independent security audit. Automated tests and report validation do not establish the security of your system or the absence of vulnerabilities in the toolkit.
