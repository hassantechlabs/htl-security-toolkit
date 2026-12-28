# Security and privacy

HTL Security Toolkit v1.0 performs local, read-only, individual-system baseline configuration checks and inventory. It is not an endpoint detection and response system, malware scanner, vulnerability scanner, forensic toolkit, or compliance certification.

- Run only on systems you own or have authorization to inspect.
- Use a trusted Python installation, Windows PowerShell installation and extraction folder.
- No administrator elevation is requested; access or feature errors remain unavailable.
- No application-initiated network probes, remote collection, or telemetry are implemented.
- Reports may include internal addresses, DNS servers, device models, and startup locations. Keep them private. Do not attach actual reports to GitHub issues or pull requests.
- Reproduce ordinary bugs using `--demo` or sanitized synthetic fixtures whenever possible.
- Report security-sensitive concerns privately through the repository's **Security and quality → Advisories → Report a vulnerability** option when available. If that option is not enabled, contact the maintainer privately or ask for a private reporting channel without posting vulnerability details. Never post exploit details, real reports, credentials, or private data in public issues.

There has not been an independent security audit. Automated tests and report validation do not establish the security of your system or the absence of vulnerabilities in the toolkit.
