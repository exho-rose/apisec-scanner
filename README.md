# apisec-scanner

A small CLI tool that checks an API for a handful of common OWASP API Top 10
misconfigurations — the kind of stuff that's easy to miss in a manual review
but takes a scanner about a second to catch.

I built this after noticing the same handful of issues (missing HSTS, CORS
reflecting arbitrary origins, JWTs with no expiry, no rate limiting on login
endpoints) kept showing up across different assessments. Wanted something
I could point at a staging API before every release instead of only catching
these during a full pentest.

**This is not a replacement for Burp Suite / a real pentest.** It's a fast
pre-flight check — six specific things, checked well, instead of a thousand
things checked shallowly.

## What it checks

| Check | What it catches |
|---|---|
| `headers` | Missing HSTS / X-Content-Type-Options / CSP, and fingerprinting headers (`Server`, `X-Powered-By`) |
| `cors` | Wildcard CORS with credentials, or CORS that reflects an arbitrary `Origin` back |
| `jwt_check` | Tokens with no `exp` claim, and whether the server accepts a forged `alg:none` token |
| `rate_limit` | Whether a burst of requests to a login/OTP-style endpoint ever gets throttled |
| `verbose_errors` | Stack traces / framework debug pages leaking on malformed requests |
| `http_methods` | Legacy methods like `TRACE`/`TRACK` still enabled (cross-site tracing risk) |

## Install

```bash
git clone https://github.com/exho-rose/apisec-scanner.git
cd apisec-scanner
pip install -r requirements.txt
```

## Usage

```bash
python -m apisec_scanner https://api.example.com
```

With the auth-aware checks turned on:

```bash
python -m apisec_scanner https://api.example.com \
  --token "$YOUR_BEARER_TOKEN" \
  --auth-test-path /api/v1/profile \
  --rate-limit-path /api/v1/login
```

Write the report out as Markdown (handy for pasting into a ticket):

```bash
python -m apisec_scanner https://api.example.com --markdown-out report.md
```

Full options:

```
positional arguments:
  base_url              Base URL of the API, e.g. https://api.example.com

options:
  --timeout SECONDS         Per-request timeout (default: 8)
  --insecure                Skip TLS certificate verification
  --token TOKEN              A valid bearer token, used for JWT alg:none testing
  --auth-test-path PATH     Path that requires --token, e.g. /api/v1/profile
  --rate-limit-path PATH    Path to burst-test for missing rate limiting
  --rate-limit-requests N   Requests to fire for the rate-limit check (default: 20)
  --markdown-out FILE       Write the report as Markdown to this file
  --no-color                Disable colored terminal output
```

Exit code is `1` if any HIGH severity finding was raised, `0` otherwise —
useful if you ever want to wire this into CI as a soft gate.

## Try it locally first

There's a small, deliberately broken Flask app in `examples/` so you can see
the scanner actually find things before pointing it at anything real:

```bash
pip install -r requirements-dev.txt
python examples/vulnerable_app.py &

TOKEN=$(curl -s http://127.0.0.1:5000/api/login | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

python -m apisec_scanner http://127.0.0.1:5000 \
  --auth-test-path /api/profile \
  --token "$TOKEN" \
  --rate-limit-path /api/login
```

Sample output from that exact run is in [`examples/sample_output.md`](examples/sample_output.md) —
it correctly flags all of the app's planted issues: missing HSTS, CORS
reflecting an arbitrary origin, a forgeable `alg:none` JWT, and no rate
limiting on `/api/login`.

## Running the tests

```bash
pip install -r requirements-dev.txt
PYTHONPATH=. pytest tests/ -v
```

## Only test what you're allowed to test

This tool sends real requests, including a burst of them for the rate-limit
check. Only point it at APIs you own or have explicit written permission to
test. Don't run this against third-party production systems.

## License

MIT — see [LICENSE](LICENSE).
