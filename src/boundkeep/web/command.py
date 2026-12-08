"""``boundkeep web``: start the read-only log viewer (spec §11 "Web 日志查看器", revision 65).

Binds 127.0.0.1 on a free port unless told otherwise, prints a one-time login link once, and
serves until interrupted. Binding any other address needs ``--unsafe-bind`` and prints a warning.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import webbrowser
from typing import Any

from boundkeep import console, paths

__all__ = ["add_parser", "cmd_web"]

INSTALL_HINT = (
    "boundkeep web needs the optional web dependencies: "
    'pip install "boundkeep[web]" (or, in a checkout, uv sync --extra web)'
)
EXIT_OK = 0
EXIT_USAGE = 2


def add_parser(sub: Any) -> None:
    p = sub.add_parser("web", help="start the read-only web log viewer on 127.0.0.1")
    p.add_argument("--port", type=int, default=0, help="the port (default: a free one)")
    p.add_argument(
        "--open",
        action="store_true",
        help="open the login link in the browser (not on a shared Linux or macOS machine: the "
        "browser's command line, which carries the link, is visible to other users there)",
    )
    p.add_argument(
        "--unsafe-bind",
        metavar="ADDRESS",
        help="listen on ADDRESS instead of 127.0.0.1 (others on that network can reach it)",
    )
    p.add_argument(
        "--log", help="the audit log to show (default: the one in boundkeep's home directory)"
    )
    p.set_defaults(func=cmd_web)


def _socket(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    if sys.platform == "win32":
        # no SO_REUSEADDR on Windows: it would let another process bind the same port
        sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", 0x4), 1)
    sock.bind((host, port))
    sock.listen(64)
    sock.setblocking(False)
    return sock


def cmd_web(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from boundkeep.web.app import create_app
        from boundkeep.web.logindex import LogIndex
        from boundkeep.web.security import Gate, host_name
    except ImportError:
        console.err(f"boundkeep: {INSTALL_HINT}")
        return EXIT_USAGE
    host = "127.0.0.1"
    extra: str | None = None
    if args.unsafe_bind is not None:  # an empty address is an error, not "not given"
        try:
            ipaddress.ip_address(args.unsafe_bind)
        except ValueError:
            console.err("boundkeep: --unsafe-bind takes an IP address")
            return EXIT_USAGE
        host = extra = args.unsafe_bind
        console.err(
            f"boundkeep: WARNING: listening on {host}, not only on this machine's loopback. "
            "Anyone who can reach that address can try to connect; the login link is still "
            "required, but your audit log is worth protecting. Stop it with Ctrl+C."
        )
    if not 0 <= args.port <= 65535:
        console.err("boundkeep: --port must be between 0 and 65535")
        return EXIT_USAGE
    try:
        sock = _socket(host, args.port)
    except OSError as exc:
        console.err(f"boundkeep: cannot listen on {host}:{args.port}: {exc}")
        return EXIT_USAGE
    port = int(sock.getsockname()[1])
    index = LogIndex(args.log or paths.audit_log_file())
    index.refresh()
    gate = Gate()
    app = create_app(index, port=port, gate=gate, extra_host=extra)
    link = f"http://{host_name(host)}:{port}/login?token={gate.token}"
    console.out("boundkeep web: read-only log viewer for " + index.path)
    console.out("open this link once (it works one time): " + link)
    console.out("stop with Ctrl+C")
    if args.open:
        webbrowser.open(link)
    config = uvicorn.Config(
        app,
        log_level="warning",
        access_log=False,  # the login link carries the token
        server_header=False,
        date_header=False,
        proxy_headers=False,
        lifespan="off",
    )
    server = uvicorn.Server(config)
    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
    return EXIT_OK
