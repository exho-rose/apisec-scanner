"""Checks for missing or weak security headers."""

import requests
from ..report import Report, Finding

REQUIRED_HEADERS = {
    "Strict-Transport-Security": (
        "HIGH",
        "Missing HSTS header — allows the API to be reached over plain HTTP, opening it up to downgrade/MITM attacks.",
    ),
    "X-Content-Type-Options": (
        "LOW",
        "Missing X-Content-Type-Options: nosniff — browsers may MIME-sniff responses in unexpected ways.",
    ),
    "Content-Security-Policy": (
        "LOW",
        "No CSP header. Less critical for pure JSON APIs, but worth setting if the API ever serves HTML/error pages.",
    ),
}

LEAKY_HEADERS = ["X-Powered-By", "Server"]


def run(base_url: str, session: requests.Session, report: Report, args) -> None:
    try:
        resp = session.get(base_url, timeout=args.timeout)
    except requests.RequestException as e:
        report.add(Finding("headers", "INFO", "Could not reach target", str(e), base_url))
        return

    for header, (severity, detail) in REQUIRED_HEADERS.items():
        if header not in resp.headers:
            report.add(Finding("headers", severity, f"Missing header: {header}", detail, base_url))

    for header in LEAKY_HEADERS:
        if header in resp.headers:
            report.add(
                Finding(
                    "headers",
                    "LOW",
                    f"Fingerprinting header present: {header}",
                    f"Response leaks '{header}: {resp.headers[header]}' — gives an attacker a head start on picking exploits for that stack version.",
                    base_url,
                )
            )
