"""The viewer's gate: Host, cross-site checks, the one-time token and the session, the headers.

Spec §11 "Web 日志查看器" (revision 65). A plain ASGI middleware, so it runs before any route
and its headers are on every response, errors included. In order, for each HTTP request:

1. ``Host`` must be ``127.0.0.1:<port>`` or ``localhost:<port>`` (or the ``--unsafe-bind`` address
   with the port): else 403. This is what stops DNS rebinding.
2. Only ``GET`` and ``HEAD``: else 405.
3. ``Origin``, when sent, must be one of those as ``http://…``; ``Sec-Fetch-Site``, when sent, must
   be ``same-origin`` or ``none`` (``same-site`` is refused: another port on the same machine is
   the same site): else 403. No CORS header is ever sent.
4. ``/login?token=…`` with the one-time token gets a new random session cookie (``HttpOnly``,
   ``SameSite=Strict``, ``Path=/``, no expiry) and a 303 to ``/``; the token is then spent. The
   cookie's name is random too, per start (revision 66, X1 MW-2): cookies do not tell ports apart,
   so with a fixed name a page on another port could plant a second ``bk_session`` and lock the
   viewer out, and two viewers in one browser pushed each other out.
5. Without that cookie: 401, and no data (``/`` gets a short page that says how to log in).

Standard library only (the ASGI interface is plain dicts and callables).
"""

from __future__ import annotations

import hmac
import ipaddress
import secrets
import threading
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any
from urllib.parse import parse_qs

__all__ = ["COOKIE_PREFIX", "CSP", "Gate", "Guard", "allowed_hosts", "host_name"]

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

# the session cookie is named this plus 16 random hex digits, new for each start
COOKIE_PREFIX = "bk_"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"content-security-policy", CSP.encode("ascii")),
    (b"x-frame-options", b"DENY"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
)
_STRIP = frozenset(name for name, _ in _HEADERS) | {
    b"access-control-allow-origin",
    b"access-control-allow-credentials",
    b"server",
}
_LOGIN_PAGE = (
    b'<!doctype html><html lang="en"><head><meta charset="utf-8">'
    b"<title>boundkeep</title></head><body><main><h1>boundkeep web</h1>"
    b"<p>Open the one-time link that <code>boundkeep web</code> printed in your terminal. "
    b"Each link works once; to get a new one, start <code>boundkeep web</code> again.</p>"
    b"</main></body></html>"
)


def host_name(address: str) -> str:
    """``address`` as a browser writes it in ``Host`` and in a URL: an IPv6 address compressed,
    lower case, in square brackets; anything else lower case."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address.lower()
    return f"[{ip.compressed}]" if ip.version == 6 else ip.compressed


def _names(extra: str | None) -> list[str]:
    names = ["127.0.0.1", "localhost"]
    if extra:
        names.append(host_name(extra))
    return names


def allowed_hosts(port: int, extra: str | None = None) -> frozenset[str]:
    """The ``Host`` values this server answers to (lower case)."""
    names = _names(extra)
    hosts = {f"{name}:{port}" for name in names}
    if port == 80:
        hosts |= set(names)
    return frozenset(hosts)


def _origins(port: int, extra: str | None) -> frozenset[str]:
    names = _names(extra)
    origins = {f"http://{name}:{port}" for name in names}
    if port == 80:
        origins |= {f"http://{name}" for name in names}
    return frozenset(origins)


class Gate:
    """The one-time login token and the session it becomes. At most one session: the token can
    be used once, so only one browser gets in per start of ``boundkeep web``."""

    def __init__(self, token: str | None = None) -> None:
        self.token = token or secrets.token_urlsafe(32)
        self.cookie = COOKIE_PREFIX + secrets.token_hex(8)
        self._spent = False
        self._session: str | None = None
        self._lock = threading.Lock()

    def login(self, offered: str) -> str | None:
        """A new session id when ``offered`` is the unspent token, else None."""
        with self._lock:
            if self._spent:
                return None
            if not hmac.compare_digest(offered.encode("utf-8"), self.token.encode("utf-8")):
                return None
            self._spent = True
            self._session = secrets.token_urlsafe(32)
            return self._session

    def valid(self, sessions: list[str]) -> bool:
        """Is one of ``sessions`` (the values of the session cookie in a request) the session?
        Each is compared in constant time: a value planted next to the real one cannot get a
        session, so it must not lock the user out either."""
        with self._lock:
            known = self._session
        if known is None:
            return False
        expected = known.encode("utf-8")
        found = False
        for session in sessions:
            found |= bool(session) and hmac.compare_digest(session.encode("utf-8"), expected)
        return found


def _headers(scope: Scope) -> dict[bytes, list[bytes]]:
    out: dict[bytes, list[bytes]] = {}
    for name, value in scope.get("headers") or ():
        out.setdefault(bytes(name).lower(), []).append(bytes(value))
    return out


def _one(headers: dict[bytes, list[bytes]], name: bytes) -> str | None:
    """The single value of ``name``; None when absent. Repeated (or undecodable): ``"\\0"``, which
    matches nothing, so a request cannot pass by sending a header twice."""
    values = headers.get(name)
    if not values:
        return None
    if len(values) > 1:
        return "\0"
    try:
        return values[0].decode("latin-1")
    except UnicodeDecodeError:  # pragma: no cover - latin-1 decodes every byte
        return "\0"


def _cookies(headers: dict[bytes, list[bytes]], name: str) -> list[str]:
    """Every value of the cookie ``name`` in the request (a browser sends one per path)."""
    found: list[str] = []
    for raw in headers.get(b"cookie", []):
        for part in raw.decode("latin-1").split(";"):
            key, sep, value = part.strip().partition("=")
            if sep and key == name:
                found.append(value)
    return found


class Guard:
    """The ASGI middleware around the viewer's app (see the module docstring)."""

    def __init__(self, app: ASGIApp, *, port: int, gate: Gate, extra_host: str | None = None):
        self.app = app
        self.gate = gate
        self.hosts = allowed_hosts(port, extra_host)
        self.origins = _origins(port, extra_host)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":  # websockets: none here
            return
        headers = _headers(scope)
        host = _one(headers, b"host")
        if host is None or host.lower() not in self.hosts:
            await _plain(send, 403, b"forbidden host")
            return
        if scope.get("method") not in ("GET", "HEAD"):
            await _plain(send, 405, b"read-only", extra=((b"allow", b"GET, HEAD"),))
            return
        origin = _one(headers, b"origin")
        if origin is not None and origin.lower() not in self.origins:
            await _plain(send, 403, b"cross-origin request refused")
            return
        site = _one(headers, b"sec-fetch-site")
        if site is not None and site.lower() not in ("same-origin", "none"):
            await _plain(send, 403, b"cross-site request refused")
            return
        path = scope.get("path") or "/"
        if path == "/login":
            await self._login(scope, send)
            return
        if not self.gate.valid(_cookies(headers, self.gate.cookie)):
            if path == "/":
                await _respond(send, 401, _LOGIN_PAGE, b"text/html; charset=utf-8")
            else:
                await _plain(send, 401, b"log in with the link boundkeep web printed")
            return
        await self.app(scope, receive, _with_headers(send))

    async def _login(self, scope: Scope, send: Send) -> None:
        query = parse_qs(bytes(scope.get("query_string") or b"").decode("latin-1"))
        offered = query.get("token", [])
        session = self.gate.login(offered[0]) if len(offered) == 1 else None
        if session is None:
            await _plain(send, 401, b"this link is not valid (each link works once)")
            return
        cookie = f"{self.gate.cookie}={session}; HttpOnly; SameSite=Strict; Path=/".encode("ascii")
        await _respond(
            send, 303, b"", b"text/plain; charset=utf-8",
            extra=((b"location", b"/"), (b"set-cookie", cookie)),
        )  # fmt: skip


def _with_headers(send: Send) -> Send:
    async def wrapped(message: Message) -> None:
        if message["type"] == "http.response.start":
            kept = [
                (bytes(n), bytes(v))
                for n, v in message.get("headers") or ()
                if bytes(n).lower() not in _STRIP
            ]
            message["headers"] = kept + list(_HEADERS)
        await send(message)

    return wrapped


async def _respond(
    send: Send,
    status: int,
    body: bytes,
    content_type: bytes,
    *,
    extra: tuple[tuple[bytes, bytes], ...] = (),
) -> None:
    headers = [
        (b"content-type", content_type),
        (b"content-length", str(len(body)).encode("ascii")),
        *extra,
        *_HEADERS,
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _plain(
    send: Send, status: int, body: bytes, *, extra: tuple[tuple[bytes, bytes], ...] = ()
) -> None:
    await _respond(send, status, body + b"\n", b"text/plain; charset=utf-8", extra=extra)
