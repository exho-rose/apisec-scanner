"""Checks JWT handling: alg:none acceptance and missing expiry.

Requires --token and --auth-test-path to be passed, since this needs
a real token issued by the target API to be useful. Skipped otherwise.
"""

import base64
import json
import requests
from ..report import Report, Finding


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def run(base_url: str, session: requests.Session, report: Report, args) -> None:
    if not args.token:
        return

    parts = args.token.split(".")
    if len(parts) != 3:
        report.add(Finding("jwt", "INFO", "Provided token is not a 3-part JWT", "Skipping JWT checks.", base_url))
        return

    header_raw, payload_raw, _sig = parts
    try:
        header = json.loads(_b64url_decode(header_raw))
        payload = json.loads(_b64url_decode(payload_raw))
    except Exception:
        report.add(Finding("jwt", "INFO", "Could not parse token", "Header/payload weren't valid JSON.", base_url))
        return

    if "exp" not in payload:
        report.add(
            Finding(
                "jwt",
                "MEDIUM",
                "JWT has no expiry claim",
                "Token payload is missing 'exp' — if this token is ever leaked (logs, browser history, referrer headers), it's valid forever.",
                base_url,
            )
        )

    if not args.auth_test_path:
        return

    # Build an alg:none token reusing the same payload, no signature.
    none_header = _b64url_encode(json.dumps({**header, "alg": "none"}).encode())
    none_payload = _b64url_encode(json.dumps(payload).encode())
    forged_token = f"{none_header}.{none_payload}."

    test_url = base_url.rstrip("/") + args.auth_test_path
    try:
        legit_resp = session.get(test_url, headers={"Authorization": f"Bearer {args.token}"}, timeout=args.timeout)
        forged_resp = session.get(test_url, headers={"Authorization": f"Bearer {forged_token}"}, timeout=args.timeout)
    except requests.RequestException as e:
        report.add(Finding("jwt", "INFO", "Could not run alg:none test", str(e), test_url))
        return

    if legit_resp.status_code < 400 and forged_resp.status_code < 400:
        report.add(
            Finding(
                "jwt",
                "HIGH",
                "Server accepts alg:none JWTs",
                f"A token with 'alg' forced to 'none' and no signature was accepted (status {forged_resp.status_code}) "
                "on the same endpoint that accepted the real token. This lets anyone forge tokens with arbitrary claims.",
                test_url,
            )
        )
