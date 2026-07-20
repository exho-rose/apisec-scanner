"""Probes for stack traces / debug info leaking in error responses."""

import requests
from ..report import Report, Finding

SIGNATURES = [
    "Traceback (most recent call last)",
    "at java.",
    "System.Exception",
    "Microsoft.AspNetCore",
    "Warning: mysql_",
    "Whitelabel Error Page",
    "django.core",
    "werkzeug.exceptions",
    "org.springframework",
]


def run(base_url: str, session: requests.Session, report: Report, args) -> None:
    probe_url = base_url.rstrip("/") + "/%00/../../this-should-404-or-500"
    try:
        resp = session.get(probe_url, timeout=args.timeout)
    except requests.RequestException:
        return

    body = resp.text[:5000]
    for sig in SIGNATURES:
        if sig in body:
            report.add(
                Finding(
                    "verbose_errors",
                    "MEDIUM",
                    "Stack trace / framework debug info in error response",
                    f"Response to a malformed request contained '{sig}', suggesting debug mode or verbose error "
                    "handling is on in an environment reachable from here. That's a roadmap for an attacker.",
                    probe_url,
                )
            )
            return
