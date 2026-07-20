# apisec-scanner report — http://127.0.0.1:5000

**Summary:** HIGH 3 · MEDIUM 2 · LOW 3 · INFO 0

## [HIGH] Missing header: Strict-Transport-Security
- endpoint: `http://127.0.0.1:5000`
- Missing HSTS header — allows the API to be reached over plain HTTP, opening it up to downgrade/MITM attacks.

## [HIGH] CORS reflects arbitrary Origin header
- endpoint: `http://127.0.0.1:5000`
- Server echoed back an attacker-supplied Origin ('https://evil-attacker-controlled.example') in Access-Control-Allow-Origin instead of validating against an allowlist. Any site can now read authenticated responses from this API via a victim's browser.

## [HIGH] Server accepts alg:none JWTs
- endpoint: `http://127.0.0.1:5000/api/profile`
- A token with 'alg' forced to 'none' and no signature was accepted (status 200) on the same endpoint that accepted the real token. This lets anyone forge tokens with arbitrary claims.

## [MEDIUM] JWT has no expiry claim
- endpoint: `http://127.0.0.1:5000`
- Token payload is missing 'exp' — if this token is ever leaked (logs, browser history, referrer headers), it's valid forever.

## [MEDIUM] No rate limiting observed
- endpoint: `http://127.0.0.1:5000/api/login`
- Sent 15 requests to this endpoint in 0.0s with no 429 response. If this is a login/OTP/password-reset endpoint, that's a brute-force / credential-stuffing risk. If it's a cheap public GET, this may be a non-issue — use judgment on which endpoints you point this at.

## [LOW] Missing header: X-Content-Type-Options
- endpoint: `http://127.0.0.1:5000`
- Missing X-Content-Type-Options: nosniff — browsers may MIME-sniff responses in unexpected ways.

## [LOW] Missing header: Content-Security-Policy
- endpoint: `http://127.0.0.1:5000`
- No CSP header. Less critical for pure JSON APIs, but worth setting if the API ever serves HTML/error pages.

## [LOW] Fingerprinting header present: Server
- endpoint: `http://127.0.0.1:5000`
- Response leaks 'Server: Werkzeug/3.1.7 Python/3.12.3' — gives an attacker a head start on picking exploits for that stack version.
