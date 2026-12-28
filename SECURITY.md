# Security and privacy

This pre-release tool performs local, individual-system baseline configuration checks. It is not an endpoint detection and response system, malware scanner, forensic toolkit, or compliance certification.

- Run only on systems you own or have authorization to inspect.
- No admin elevation is requested; access errors remain unavailable.
- No telemetry, network probes, or remote collection are intentionally performed by the toolkit.
- Reports may include internal addresses, DNS servers, device models, and startup locations. Keep them private. Do not attach actual reports to GitHub issues or pull requests.
- Reproduce bugs using `--demo` or sanitized synthetic fixtures whenever possible.
- Do not publish a vulnerability that could expose a user's data; contact the repository maintainer privately once a private reporting channel is configured.

We have not performed an independent security audit. Public distribution is gated on acceptance testing and license approval.
