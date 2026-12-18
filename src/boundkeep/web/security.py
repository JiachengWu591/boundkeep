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

With ``--control`` (spec §11 "Web 控制台的写操作", revision 70) the same gate is narrower and
has one door more. Only ``127.0.0.1:<port>`` is this server (another user of the machine can
listen on the same port of ``[::1]``, where ``localhost`` may lead). The login redirects to
``/#<page token>``: a browser sends the fragment to no server. Everything under
``/api/control/`` needs that token in ``X-Boundkeep-Page``. ``POST`` is accepted for the paths in
``WRITE_PATHS`` only, and then, in order: ``Origin`` must be there and be ours,
``Sec-Fetch-Site`` must be ``same-origin`` when sent, the cookie, the page token,
``Content-Type: application/json``, at most ``MAX_BODY`` bytes, and the write token in
``X-Boundkeep-Write`` (except for asking for the code that earns it, and for locking).

Standard library only (the ASGI interface is plain dicts and callables).
"""

from __future__ import annotations

import hmac
import ipaddress
import secrets
import threading
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any, Protocol
from urllib.parse import parse_qs

__all__ = [
    "COOKIE_PREFIX",
    "CSP",
    "MAX_BODY",
    "WRITE_PATHS",
    "Gate",
    "Guard",
    "Tokens",
    "allowed_hosts",
    "host_name",
]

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
    b'<p lang="zh-CN">'
    + "请打开 <code>boundkeep web</code> 在终端里打印的一次性链接。每个链接只能用一次；"  # noqa: RUF001
    "要新的就重新运行 <code>boundkeep web</code>，或者重新打开 boundkeep。</p>".encode()  # noqa: RUF001
    + b"</main></body></html>"
)


MAX_BODY = 256 * 1024
CONTROL_PREFIX = "/api/control/"
UNLOCK_PATH = "/api/control/unlock"
LOCK_PATH = "/api/control/lock"
# asking for the code that earns the write token, and giving the power away: the page token does
NO_WRITE_TOKEN = frozenset({UNLOCK_PATH, LOCK_PATH})
WRITE_PATHS = frozenset(
    {
        UNLOCK_PATH,
        LOCK_PATH,
        "/api/control/decide",
        "/api/control/policy/check",
        "/api/control/policy/undo",
        "/api/control/policy/write",
        "/api/control/policy/preview",
        "/api/control/policy/send",
    }
)


class Tokens(Protocol):
    """What the gate asks of ``web.control.Control``."""

    page_token: str

    def page_ok(self, offered: str | None) -> bool: ...

    def write_ok(self, offered: str | None) -> bool: ...


def host_name(address: str) -> str:
    """``address`` as a browser writes it in ``Host`` and in a URL: an IPv6 address compressed,
    lower case, in square brackets; anything else lower case."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address.lower()
    return f"[{ip.compressed}]" if ip.version == 6 else ip.compressed


def _names(extra: str | None, control: bool = False) -> list[str]:
    if control:
        return ["127.0.0.1"]
    names = ["127.0.0.1", "localhost"]
    if extra:
        names.append(host_name(extra))
    return names


def allowed_hosts(port: int, extra: str | None = None, *, control: bool = False) -> frozenset[str]:
    """The ``Host`` values this server answers to (lower case)."""
    names = _names(extra, control)
    hosts = {f"{name}:{port}" for name in names}
    if port == 80:
        hosts |= set(names)
    return frozenset(hosts)


def _origins(port: int, extra: str | None, control: bool = False) -> frozenset[str]:
    names = _names(extra, control)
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

    @property
    def logged_in(self) -> bool:
        """Somebody opened the link."""
        with self._lock:
            return self._session is not None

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

    def __init__(
        self,
        app: ASGIApp,
        *,
        port: int,
        gate: Gate,
        extra_host: str | None = None,
        control: Tokens | None = None,
    ):
        if control is not None and extra_host is not None:
            raise ValueError("--control is only for 127.0.0.1")
        self.app = app
        self.gate = gate
        self.control = control
        self.hosts = allowed_hosts(port, extra_host, control=control is not None)
        self.origins = _origins(port, extra_host, control is not None)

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
        path = scope.get("path") or "/"
        writes = scope.get("method") == "POST" and self.control is not None and path in WRITE_PATHS
        if not writes and scope.get("method") not in ("GET", "HEAD"):
            await _plain(send, 405, b"read-only", extra=((b"allow", b"GET, HEAD"),))
            return
        origin = _one(headers, b"origin")
        if (origin is None and writes) or (
            origin is not None and origin.lower() not in self.origins
        ):
            await _plain(send, 403, b"cross-origin request refused")
            return
        site = _one(headers, b"sec-fetch-site")
        sites = ("same-origin",) if writes else ("same-origin", "none")
        if site is not None and site.lower() not in sites:
            await _plain(send, 403, b"cross-site request refused")
            return
        if path == "/login":
            await self._login(scope, send)
            return
        if not self.gate.valid(_cookies(headers, self.gate.cookie)):
            if path == "/":
                await _respond(send, 401, _LOGIN_PAGE, b"text/html; charset=utf-8")
            else:
                await _plain(send, 401, b"log in with the link boundkeep web printed")
            return
        if self.control is not None and path.startswith(CONTROL_PREFIX):
            if not self.control.page_ok(_one(headers, b"x-boundkeep-page")):
                await _plain(
                    send, 403, b"this page has no token: start boundkeep web --control again"
                )
                return
            if writes:
                replayed = await self._checked_body(self.control, path, headers, receive, send)
                if replayed is None:
                    return
                receive = replayed
        await self.app(scope, receive, _with_headers(send))

    async def _checked_body(
        self,
        control: Tokens,
        path: str,
        headers: dict[bytes, list[bytes]],
        receive: Receive,
        send: Send,
    ) -> Receive | None:
        """The last three checks of a write, and its body again for the app; None: refused."""
        kind = (_one(headers, b"content-type") or "").split(";")[0].strip().lower()
        if kind != "application/json":
            await _plain(send, 415, b"application/json only")
            return None
        body = await _read_body(headers, receive)
        if body is None:
            await _plain(send, 413, b"the body is too large")
            return None
        if path not in NO_WRITE_TOKEN and not control.write_ok(_one(headers, b"x-boundkeep-write")):
            await _plain(send, 403, b"unlock the page first")
            return None
        return _replay(body, receive)

    async def _login(self, scope: Scope, send: Send) -> None:
        query = parse_qs(bytes(scope.get("query_string") or b"").decode("latin-1"))
        offered = query.get("token", [])
        session = self.gate.login(offered[0]) if len(offered) == 1 else None
        if session is None:
            await _plain(send, 401, b"this link is not valid (each link works once)")
            return
        cookie = f"{self.gate.cookie}={session}; HttpOnly; SameSite=Strict; Path=/".encode("ascii")
        target = b"/"
        if self.control is not None:
            target = b"/#" + self.control.page_token.encode("ascii")
        await _respond(
            send, 303, b"", b"text/plain; charset=utf-8",
            extra=((b"location", target), (b"set-cookie", cookie)),
        )  # fmt: skip


async def _read_body(headers: dict[bytes, list[bytes]], receive: Receive) -> bytes | None:
    """The request body, or None when it is over ``MAX_BODY`` (as announced, or as it comes)."""
    length = _one(headers, b"content-length")
    if length is not None and (not length.isascii() or not length.isdigit() or len(length) > 9):
        return None
    if length is not None and int(length) > MAX_BODY:
        return None
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return None  # the client went away
        body += message.get("body") or b""
        if len(body) > MAX_BODY:
            return None
        if not message.get("more_body"):
            return bytes(body)


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def again() -> Message:
        nonlocal sent
        if sent:
            return await receive()
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return again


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
