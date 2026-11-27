"""Komisar relying-party backend example.

Exchange the browser's one-time authorization code at POST /v1/token, verify
the ES256 id_token against the service JWKS (PyJWT PyJWKClient), then establish
an application-local session. Only httpx + PyJWT[crypto] are required; the demo
HTTP surface uses the stdlib http.server.
"""

import json
import os
import secrets
import threading
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import jwt
from jwt import PyJWKClient

API_URL = os.environ.get("KOMISAR_API_URL", "http://localhost:3000")
CLIENT_ID = os.environ.get("KOMISAR_CLIENT_ID", "default")
CLIENT_SECRET = os.environ.get("KOMISAR_CLIENT_SECRET", "dev-client-secret-change-me")
REDIRECT_URI = os.environ.get("KOMISAR_REDIRECT_URI", "http://localhost:4000/callback")
PORT = int(os.environ.get("PORT", "4000"))
SESSION_COOKIE = "komisar_session"

# Caches the JWK set for ~5 minutes; refetches on unknown kid.
jwks = PyJWKClient(f"{API_URL}/.well-known/jwks.json")

# Application-local sessions. Replace with your real session store; the
# 120-second id_token itself is not a session.
_sessions: dict[str, dict] = {}
_sessions_lock = threading.Lock()


class KomisarExchangeError(Exception):
    """Raised when POST /v1/token rejects the code exchange."""


def exchange_code(code: str, code_verifier: str) -> str:
    """Step 3: exchange the one-time code + PKCE verifier at POST /v1/token."""
    resp = httpx.post(
        f"{API_URL}/v1/token",
        json={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": code_verifier,
        },
        timeout=10.0,
    )
    try:
        body = resp.json()
    except json.JSONDecodeError as exc:
        raise KomisarExchangeError(f"token exchange failed ({resp.status_code})") from exc
    if resp.status_code != 200 or not body.get("id_token"):
        message = (body.get("error") or {}).get("message") or f"token exchange failed ({resp.status_code})"
        raise KomisarExchangeError(message)
    return body["id_token"]


def verify_id_token(id_token: str, nonce: str) -> dict:
    """Step 4: verify ES256 signature via JWKS, iss, aud, exp, and nonce."""
    signing_key = jwks.get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["ES256"],
        audience=CLIENT_ID,
        issuer=API_URL,
    )
    # claims: sub (pairwise), jti, rid, auth_time, acr, amr; optional
    # preferred_username, email/email_verified, roles, groups, ctx_hash, act.
    if claims.get("nonce") != nonce:
        raise ValueError("nonce mismatch")
    return claims


def _session_id(handler: BaseHTTPRequestHandler) -> str | None:
    jar = cookies.SimpleCookie(handler.headers.get("Cookie"))
    morsel = jar.get(SESSION_COOKIE)
    return morsel.value if morsel else None


class Handler(BaseHTTPRequestHandler):
    server_version = "komisar-python-example/0.1"

    def _json(self, status: int, payload: dict, extra_headers: dict | None = None) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length))

    # Step 2: the browser callback POSTs {code, codeVerifier, nonce} here.
    def do_POST(self) -> None:  # noqa: N802 - stdlib API
        if self.path == "/api/exchange":
            try:
                data = self._read_json()
                code, verifier, nonce = data.get("code"), data.get("codeVerifier"), data.get("nonce")
                if not all(isinstance(v, str) for v in (code, verifier, nonce)):
                    raise ValueError("code, codeVerifier, and nonce are required")
                id_token = exchange_code(code, verifier)
                claims = verify_id_token(id_token, nonce)
            except (ValueError, KomisarExchangeError, jwt.PyJWTError, httpx.HTTPError) as exc:
                self._json(400, {"error": str(exc)})
                return

            sid = secrets.token_urlsafe(32)
            with _sessions_lock:
                _sessions[sid] = claims
            secure = self.headers.get("X-Forwarded-Proto") == "https"
            cookie = (
                f"{SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"
                + ("; Secure" if secure else "")
            )
            self._json(200, {"ok": True, "claims": claims}, {"Set-Cookie": cookie})
            return

        if self.path == "/api/logout":
            sid = _session_id(self)
            if sid:
                with _sessions_lock:
                    _sessions.pop(sid, None)
            self._json(200, {"ok": True}, {"Set-Cookie": f"{SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0"})
            return

        self._json(404, {"error": "not found"})

    def do_GET(self) -> None:  # noqa: N802 - stdlib API
        if self.path == "/api/me":
            sid = _session_id(self)
            with _sessions_lock:
                claims = _sessions.get(sid or "")
            if not claims:
                self._json(401, {"error": "not signed in"})
                return
            self._json(200, {"claims": claims})
            return
        self._json(404, {"error": "not found"})

    def log_message(self, fmt: str, *args: object) -> None:
        return  # keep the demo quiet


if __name__ == "__main__":
    print(f"komisar python example on http://localhost:{PORT} (api={API_URL})")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
