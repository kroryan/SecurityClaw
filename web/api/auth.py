"""Access control for the SecurityClaw web API.

Every ``/api/*`` route except the login endpoints requires the operator API
token, presented either as ``Authorization: Bearer <token>`` (CLI/automation)
or as the HttpOnly, SameSite=Strict session cookie set by the login endpoints
(browser UI). On top of that:

* ``Host`` headers are checked against an allow-list, which defeats DNS
  rebinding against a service bound to loopback.
* State-changing requests carrying an ``Origin`` header must come from an
  allowed origin (CSRF defence in depth behind the SameSite cookie).

The token comes from ``SECURITYCLAW_API_TOKEN`` or is generated once and
stored in ``data/api_token`` (owner-only permissions where the OS supports it).
Authentication can only be disabled with ``SECURITYCLAW_API_AUTH=disabled``,
which ``run_service`` refuses on anything but a loopback bind.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import secrets
import socket
import threading
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]
TOKEN_PATH = ROOT / "data" / "api_token"
COOKIE_NAME = "securityclaw_session"
PUBLIC_API_PATHS = frozenset({"/api/auth/login", "/api/auth/logout", "/api/auth/status"})
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DEFAULT_ALLOWED_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_ALLOWED_ORIGINS = frozenset({
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:7799",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:7799",
})

_token_lock = threading.Lock()
_cached_token: str | None = None


def auth_disabled() -> bool:
    return os.getenv("SECURITYCLAW_API_AUTH", "").strip().lower() in {"disabled", "off", "0", "false"}


def is_loopback_host(host: str) -> bool:
    host = (host or "").strip().strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def get_api_token() -> str:
    """Return the operator API token, generating and persisting it on first use."""
    global _cached_token
    env_token = os.getenv("SECURITYCLAW_API_TOKEN", "").strip()
    if env_token:
        if len(env_token) < 24:
            raise RuntimeError("SECURITYCLAW_API_TOKEN must be at least 24 characters long")
        return env_token
    with _token_lock:
        if _cached_token:
            return _cached_token
        if TOKEN_PATH.is_file():
            stored = TOKEN_PATH.read_text(encoding="utf-8").strip()
            if len(stored) >= 24:
                _cached_token = stored
                return stored
        TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        token = secrets.token_urlsafe(32)
        fd = os.open(str(TOKEN_PATH), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
        try:
            os.chmod(TOKEN_PATH, 0o600)
        except OSError:
            pass
        _cached_token = token
        logger.warning("Generated a new SecurityClaw API token in %s", TOKEN_PATH)
        return token


def token_matches(candidate: str | None) -> bool:
    if not candidate:
        return False
    return secrets.compare_digest(str(candidate).encode("utf-8"), get_api_token().encode("utf-8"))


def _split_env_list(name: str) -> set[str]:
    return {item.strip().lower() for item in os.getenv(name, "").split(",") if item.strip()}


def allowed_hosts() -> set[str] | None:
    """Return allowed Host names, or None when any host is accepted."""
    configured = _split_env_list("SECURITYCLAW_ALLOWED_HOSTS")
    if "*" in configured:
        return None
    return set(DEFAULT_ALLOWED_HOSTS) | configured


def allowed_origins() -> set[str]:
    return set(DEFAULT_ALLOWED_ORIGINS) | _split_env_list("SECURITYCLAW_ALLOWED_ORIGINS")


def discover_bind_hosts(bind_host: str) -> list[str]:
    """Names this machine can legitimately be reached by for a given bind address."""
    if is_loopback_host(bind_host):
        return []
    if bind_host not in {"0.0.0.0", "::", ""}:
        return [bind_host]
    names: set[str] = set()
    try:
        hostname = socket.gethostname()
        names.add(hostname)
        _, aliases, addresses = socket.gethostbyname_ex(hostname)
        names.update(aliases)
        names.update(addresses)
    except OSError:
        pass
    return sorted(name.lower() for name in names if name)


def _host_name(host_header: str) -> str:
    host_header = (host_header or "").strip().lower()
    if host_header.startswith("["):
        return host_header[1:].split("]", 1)[0]
    if host_header.count(":") == 1:
        return host_header.rsplit(":", 1)[0]
    return host_header


def _request_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.cookies.get(COOKIE_NAME)


def is_authenticated(request: Request) -> bool:
    return auth_disabled() or token_matches(_request_token(request))


def _origin_allowed(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True
    origin = origin.rstrip("/").lower()
    if origin in allowed_origins():
        return True
    parsed = urlsplit(origin)
    host_header = request.headers.get("host", "").lower()
    return parsed.netloc == host_header and parsed.scheme in {"http", "https"}


def set_session_cookie(response, request: Request) -> None:
    response.set_cookie(
        COOKIE_NAME,
        get_api_token(),
        httponly=True,
        samesite="strict",
        secure=request.url.scheme == "https",
        path="/",
        max_age=12 * 3600,
    )


async def security_middleware(request: Request, call_next):
    hosts = allowed_hosts()
    if hosts is not None and _host_name(request.headers.get("host", "")) not in hosts:
        return JSONResponse(
            {"detail": "Invalid Host header. Add it to SECURITYCLAW_ALLOWED_HOSTS if this is intended."},
            status_code=400,
        )

    path = request.url.path
    if path.startswith("/api/") or path == "/api":
        if request.method in UNSAFE_METHODS and not _origin_allowed(request):
            return JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)
        if path not in PUBLIC_API_PATHS and not is_authenticated(request):
            return JSONResponse(
                {"detail": "Authentication required"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response
