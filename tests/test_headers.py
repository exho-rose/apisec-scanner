import argparse
import requests
import responses  # type: ignore

from apisec_scanner.checks import headers
from apisec_scanner.report import Report


def _args():
    return argparse.Namespace(timeout=5)


@responses.activate
def test_flags_missing_hsts_header():
    responses.add(responses.GET, "http://example.test/", body="{}", status=200)

    report = Report(target="http://example.test")
    session = requests.Session()
    headers.run("http://example.test/", session, report, _args())

    titles = [f.title for f in report.findings]
    assert any("Strict-Transport-Security" in t for t in titles)


@responses.activate
def test_no_finding_when_headers_present():
    responses.add(
        responses.GET,
        "http://example.test/",
        body="{}",
        status=200,
        headers={
            "Strict-Transport-Security": "max-age=63072000",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'",
        },
    )

    report = Report(target="http://example.test")
    session = requests.Session()
    headers.run("http://example.test/", session, report, _args())

    assert report.findings == []
