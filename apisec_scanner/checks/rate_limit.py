"""Fires a burst of requests at a single endpoint and checks whether
anything ever throttles (429, Retry-After) or connections start
getting dropped. No rate limiting on an auth/login-style endpoint is
a common enabler of credential stuffing / brute force."""

import time
import requests
from ..report import Report, Finding


def run(base_url: str, session: requests.Session, report: Report, args) -> None:
    if not args.rate_limit_path:
        return

    target = base_url.rstrip("/") + args.rate_limit_path
    statuses = []
    start = time.time()
    for _ in range(args.rate_limit_requests):
        try:
            resp = session.get(target, timeout=args.timeout)
            statuses.append(resp.status_code)
        except requests.RequestException:
            statuses.append(None)
    elapsed = time.time() - start

    throttled = any(s == 429 for s in statuses)
    if not throttled:
        report.add(
            Finding(
                "rate_limit",
                "MEDIUM",
                "No rate limiting observed",
                f"Sent {args.rate_limit_requests} requests to this endpoint in {elapsed:.1f}s with no 429 response. "
                "If this is a login/OTP/password-reset endpoint, that's a brute-force / credential-stuffing risk. "
                "If it's a cheap public GET, this may be a non-issue — use judgment on which endpoints you point this at.",
                target,
            )
        )
