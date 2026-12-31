"""Real HTTP smoke test against a disposable, explicitly bootstrapped RBAC instance.

Never run this script against production: it creates users and changes their roles.
"""
import json
import os
import secrets
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
parsed = urlparse(base)
if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost"):
    raise SystemExit("Smoke test requires a disposable local HTTP instance")


def call(method, path, body=None, token=None, *, accept="application/json", content_type="application/json"):
    headers = {"Accept": accept}
    if body is not None:
        headers["Content-Type"] = content_type
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(base.rstrip("/") + path,
                  data=json.dumps(body).encode() if body is not None else None,
                  headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as res:
            status, raw = res.status, res.read()
    except HTTPError as error:
        status, raw = error.code, error.read()
    try:
        payload = json.loads(raw) if raw else {}
    except ValueError:
        payload = {}
    return status, payload


def expect(method, path, code, body=None, token=None):
    status, result = call(method, path, body, token)
    assert status == code, f"{method} {path}: expected {code}, got {status}"
    return result


admin_credentials = {
    "username": os.environ["APP_BOOTSTRAP_ADMIN_USERNAME"],
    "password": os.environ["APP_BOOTSTRAP_ADMIN_PASSWORD"],
}
deadline = time.monotonic() + 90
while True:
    try:
        status, admin = call("POST", "/api/auth/login", admin_credentials)
        if status == 200:
            break
    except (URLError, TimeoutError, ConnectionError):
        pass
    if time.monotonic() >= deadline:
        raise SystemExit("Disposable application did not become ready")
    time.sleep(2)
admin_token = admin["accessToken"]
assert "ADMIN" in admin["roles"]
name = "smoke-" + secrets.token_hex(6)
user = {"username": name, "email": name + "@example.invalid", "password": secrets.token_urlsafe(24)}
expect("POST", "/api/auth/register", 400, {**user, "roles": ["ADMIN"]})
created = expect("POST", "/api/auth/register", 201, user)
assert created["roles"] == ["USER"]
token = expect("POST", "/api/auth/login", 200,
               {"username": user["username"], "password": user["password"]})["accessToken"]
expect("GET", "/api/auth/me", 401)
me = expect("GET", "/api/auth/me", 200, token=token)
assert me["username"] == name and "password" not in me
assert expect("POST", "/api/auth/me", 405, token=token)["status"] == 405
status, payload = call("POST", "/api/auth/login", {"username": name}, content_type="text/plain")
assert status == 415 and payload["status"] == 415
status, payload = call("GET", "/api/auth/me", token=token, accept="image/png")
assert status == 406
expect("GET", "/api/admin/dashboard", 403, token=token)
expect("GET", "/api/admin/dashboard", 200, token=admin_token)
expect("GET", "/api/moderator/reports", 403, token=token)
route = f"/api/users/{created['userId']}/roles"
expect("PUT", route, 403, {"roles": ["MODERATOR"]}, token)
expect("PUT", route, 200, {"roles": ["MODERATOR"]}, admin_token)
expect("GET", "/api/moderator/reports", 200, token=token)
expect("PUT", route, 200, {"roles": ["USER"]}, admin_token)
expect("GET", "/api/moderator/reports", 403, token=token)
print("HTTP smoke passed: signup, login, authorization, profile redaction, role grant/revocation, HTTP error contracts.")
