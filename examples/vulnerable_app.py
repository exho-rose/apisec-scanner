"""A tiny, deliberately flawed Flask API used to demo apisec-scanner locally.

Run it, then point the scanner at it:

    python examples/vulnerable_app.py &
    python -m apisec_scanner http://127.0.0.1:5000 \
        --auth-test-path /api/profile \
        --token <paste a token printed by /api/login> \
        --rate-limit-path /api/login

Do not deploy this app anywhere. It exists purely to give the scanner
something real to find issues in.
"""

from flask import Flask, jsonify, request

app = Flask(__name__)
app.config["DEBUG"] = True  # intentionally verbose errors, for the demo


@app.after_request
def add_cors(resp):
    # Intentionally broken: reflects any Origin, no allowlist.
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/")
def root():
    return jsonify(status="ok")


@app.route("/api/login", methods=["GET", "POST"])
def login():
    # No rate limiting on purpose, for the demo.
    return jsonify(token="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vLXVzZXIifQ.fakesig")


@app.route("/api/profile")
def profile():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify(error="unauthorized"), 401
    # Intentionally naive: doesn't actually verify the signature.
    return jsonify(user="demo-user")


@app.route("/crash")
def crash():
    raise RuntimeError("boom")  # triggers Flask's debug traceback page


if __name__ == "__main__":
    app.run(port=5000)
