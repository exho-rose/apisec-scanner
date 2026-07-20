"""Checks for permissive/misconfigured CORS policies."""

import requests
from ..report import Report, Finding


def run(base_url: str, session: requests.Session, report: Report, args) -> None:
    evil_origin = "https://evil-attacker-controlled.example"
    try:
        resp = session.get(base_url, timeout=args.timeout, headers={"Origin": evil_origin})
    except requests.RequestException:
        return

    acao = resp.headers.get("Access-Control-Allow-Origin")
    acac = resp.headers.get("Access-Control-Allow-Credentials")

    if acao == "*" and acac and acac.lower() == "true":
        report.add(
            Finding(
                "cors",
                "HIGH",
                "CORS wildcard combined with credentials",
                "Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true is invalid per spec in most browsers, "
                "but misconfigured proxies/frameworks sometimes still emit it — check manually, this combo effectively disables the same-origin policy for cookies/auth.",
                base_url,
            )
        )
    elif acao == evil_origin:
        report.add(
            Finding(
                "cors",
                "HIGH",
                "CORS reflects arbitrary Origin header",
                f"Server echoed back an attacker-supplied Origin ('{evil_origin}') in Access-Control-Allow-Origin instead of validating "
                "against an allowlist. Any site can now read authenticated responses from this API via a victim's browser.",
                base_url,
            )
        )
    elif acao == "*":
        report.add(
            Finding(
                "cors",
                "INFO",
                "CORS allows any origin (no credentials)",
                "Access-Control-Allow-Origin: * with no credentials flag. Usually fine for public read-only endpoints — "
                "confirm this endpoint doesn't return anything sensitive.",
                base_url,
            )
        )
