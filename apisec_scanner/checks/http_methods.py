"""Checks which HTTP methods the server admits to supporting via OPTIONS,
and flags legacy/dangerous ones that are rarely intentional on an API."""

import requests
from ..report import Report, Finding

RISKY_METHODS = {"TRACE", "TRACK", "CONNECT"}


def run(base_url: str, session: requests.Session, report: Report, args) -> None:
    try:
        resp = session.options(base_url, timeout=args.timeout)
    except requests.RequestException:
        return

    allow = resp.headers.get("Allow", "")
    methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
    risky_found = methods & RISKY_METHODS

    if risky_found:
        report.add(
            Finding(
                "http_methods",
                "LOW",
                f"Legacy HTTP method(s) enabled: {', '.join(sorted(risky_found))}",
                "TRACE/TRACK can be used for cross-site tracing (XST) attacks against cookies marked HttpOnly. "
                "Usually safe to disable at the web server/proxy level if not needed.",
                base_url,
            )
        )
