# Contributing

This project is in private pre-release. Until the maintainer approves a public release and license, treat it as a private project.

## Development

1. Use Python 3.10+ and a clean local copy of the source.
2. Run `python -m unittest discover -v`.
3. Run `python htl_security_toolkit.py --demo` for a non-invasive UI preview.
4. For collector changes, mock subprocess calls in tests. Live validation requires an authorized Windows lab device.
5. Keep changes read-only and local. Do not add network calls, telemetry, auto-remediation, privilege escalation, or collection of sensitive identifiers without an explicit design decision.
6. Never commit real endpoint diagnostic reports, screenshots, credentials, or internal network details.
7. Document limitations and avoid unsupported claims of malware detection.

For bugs, include version, OS family/build, expected behavior, actual behavior, and sanitized steps. Report private security issues using the guidance in SECURITY.md.
