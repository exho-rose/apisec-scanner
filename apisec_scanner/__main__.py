import argparse
import sys

import requests

from .checks import ALL_CHECKS
from .report import Report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apisec-scanner",
        description="Lightweight checks for common OWASP API Top 10 misconfigurations. "
        "Only run this against APIs you own or have explicit permission to test.",
    )
    p.add_argument("base_url", help="Base URL of the API, e.g. https://api.example.com")
    p.add_argument("--timeout", type=float, default=8.0, help="Per-request timeout in seconds (default: 8)")
    p.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    p.add_argument("--token", help="A valid bearer token, used for JWT alg:none testing")
    p.add_argument(
        "--auth-test-path",
        help="Path (relative to base_url) that requires the --token, e.g. /api/v1/profile",
    )
    p.add_argument(
        "--rate-limit-path",
        help="Path to burst-test for missing rate limiting, e.g. /api/v1/login",
    )
    p.add_argument("--rate-limit-requests", type=int, default=20, help="Requests to fire for the rate-limit check (default: 20)")
    p.add_argument("--markdown-out", help="Write the report as Markdown to this file path")
    p.add_argument("--no-color", action="store_true", help="Disable colored terminal output")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    session = requests.Session()
    session.verify = not args.insecure

    report = Report(target=args.base_url)

    for check in ALL_CHECKS:
        try:
            check(args.base_url, session, report, args)
        except Exception as e:  # a single check failing shouldn't kill the whole run
            print(f"warning: check '{check.__module__}' raised {e!r}, skipping", file=sys.stderr)

    report.print_summary(use_color=not args.no_color)

    if args.markdown_out:
        with open(args.markdown_out, "w") as f:
            f.write(report.to_markdown())
        print(f"\nMarkdown report written to {args.markdown_out}")

    high_count = sum(1 for f in report.findings if f.severity == "HIGH")
    return 1 if high_count else 0


if __name__ == "__main__":
    sys.exit(main())
