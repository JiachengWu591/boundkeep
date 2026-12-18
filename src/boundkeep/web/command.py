"""``boundkeep web``: start the read-only log viewer (spec §11 "Web 日志查看器", revision 65).

Binds 127.0.0.1 on a free port unless told otherwise, prints a one-time login link once, and
serves until interrupted. Binding any other address needs ``--unsafe-bind`` and prints a warning.

``--control`` (revision 70) adds the approval page and the policy editor. It changes the gate, so it
starts only for a person at a terminal, outside Claude Code, on 127.0.0.1, with the daemon running;
and that terminal stays part of it: the codes the page shows are typed here.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import os
import socket
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from boundkeep import console, install, paths, trust
from boundkeep.apptext import LANGS, Say
from boundkeep.settings_io import SettingsError

if TYPE_CHECKING:
    from boundkeep.web.control import Control

__all__ = ["add_parser", "cmd_web"]

INSTALL_HINT = (
    "boundkeep web needs the optional web dependencies: "
    'pip install "boundkeep[web]" (or, in a checkout, uv sync --extra web)'
)
EXIT_OK = 0
EXIT_USAGE = 2
_ENGLISH = Say("en")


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
        "--control",
        action="store_true",
        help="also answer Claude Code's questions and add policy rules on the page (a command for "
        "you, in your own terminal: the page's codes are typed there)",
    )
    p.add_argument(
        "--lang", choices=LANGS, help="the language (default: the display language of Windows)"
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


# --------------------------------------------------------------------------------------------
# --control
# --------------------------------------------------------------------------------------------


def person_refused() -> str | None:
    """Why this is not a person at a terminal, or None (the two checks of ``trust add``)."""
    marker = trust.agent_environment()
    if marker is not None:
        return (
            f"refused inside a process Claude Code started ({marker} is set): it answers questions "
            "and changes the policy, so it is a command for you, in your own terminal"
        )
    if not trust._stdin_is_tty():
        return "needs an interactive terminal: the codes that the page shows are typed into it"
    return None


def control_refused(args: argparse.Namespace) -> str | None:
    """Why the console must not start here, or None."""
    problem = person_refused()
    if problem is not None:
        return problem
    if args.unsafe_bind is not None:
        return (
            "not together with --unsafe-bind: the console is only for this machine (there is no "
            "HTTPS, and others on that network could try to answer for you)"
        )
    if args.port:
        return (
            "not together with --port: a console that was locked is started again on another port, "
            "so that nothing an agent left in the old page can reach the new one"
        )
    return None


def _yes(question: str, say: Say = _ENGLISH) -> bool:
    try:
        return input(say("type-yes", question=question)).strip().lower() == "yes"
    except (EOFError, KeyboardInterrupt):
        return False


def install_notes(say: Say = _ENGLISH) -> tuple[str | None, str | None]:
    """(what needs a yes: sessions without the hooks cannot lock the console, a hint when no
    install has the approval hook)."""
    try:
        records = install.load_manifest(paths.manifest_file())
    except (SettingsError, OSError):
        records = []
    risk = None
    if not any(record.scope == "user" for record in records):
        risk = say("no-user-install")
    hint = None
    if not any(install.has_web_approval(record) for record in records):
        hint = say("no-approval-hook")
    return risk, hint


def start_control(
    port: int,
    stop: threading.Event,
    *,
    name: str = "boundkeep web --control",
    new_window: bool = False,
    say: Say = _ENGLISH,
) -> Control | None:
    """The console, known to the daemon and kept alive by a thread until ``stop``; None when the
    daemon is not there or the user did not say yes (already printed). ``boundkeep app`` starts the
    same one under its own ``name``, and opens the page in a ``new_window`` of a browser of its own
    (revision 75): every question is asked there too, only one is worded for it."""
    from boundkeep.web.confirm import Refused
    from boundkeep.web.control import (
        BEAT_S,
        Control,
        describe_browser,
        describe_calls,
        running_for,
    )
    from boundkeep.web.link import DaemonLink, LinkError

    control = Control(DaemonLink(), console.out, say)
    control.tell_over = not new_window
    try:
        state = control.link.open(port)
    except LinkError as exc:
        console.err(f"{name}: {say.phrase(str(exc))}")
        return None

    def beat() -> None:
        while not stop.wait(BEAT_S):
            control.beat()

    # from here on: the daemon drops a console it has not heard from for ten seconds
    threading.Thread(target=beat, daemon=True).start()
    risk, hint = install_notes(say)
    agreed = risk is None
    if risk is not None:
        console.out(risk)
        agreed = _yes(say("no-user-install-ask"), say)
    if agreed and state["running_upto"]:
        for line in describe_calls(state, say):
            console.out(line)
        agreed = _yes(say("calls-ask"), say)
        control.dismissed = state["running_upto"]
    used = describe_browser(state, say, new_window=new_window)
    control.browser_driven = bool(used)
    if agreed and used:
        for line in used:
            console.out(line)
        agreed = _yes(say("browser-window-ask" if new_window else "browser-link-ask"), say)
    if agreed:
        console.out(running_for(state, say))
        try:
            now = control._ask("state")
            # one that ran while the questions were asked can have typed the answers
            typed = now["terminal_running"] or state["terminal_running"]
            if now["terminal_seq"] != state["terminal_seq"] or typed:
                raise Refused(
                    "an agent used a terminal tool, or an MCP tool boundkeep does not know, "
                    "meanwhile; start again"
                )
        except Refused as exc:
            console.err(f"{name}: {say.phrase(str(exc))}")
            agreed = False
    if not agreed:
        console.err(say("not-started", name=name))
        with contextlib.suppress(LinkError):
            control.link.call("close")
        return None
    if hint is not None:
        console.out(hint)
    return control


def read_terminal(typed: Callable[[str], None], stop: threading.Event) -> None:
    """Hand each line of the terminal to ``typed`` until ``stop``.

    Read with ``os.read``, not ``input``: a thread blocked in the buffered reader holds its lock,
    and the interpreter aborts over that when the server stops. An empty read is the end of the
    input, or on Windows a Ctrl+C that interrupted the read."""
    rest = b""
    empty = 0
    while not stop.is_set() and empty < 20:
        try:
            chunk = os.read(0, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            empty += 1
            time.sleep(0.1)
            continue
        empty = 0
        rest += chunk
        *lines, rest = rest.split(b"\n")
        rest = rest[-4096:]
        for line in lines:
            typed(line.decode("utf-8", "replace"))


def run_server(
    app: Any,
    sock: socket.socket,
    stop: threading.Event,
    *,
    closing: threading.Event,
    control: Control | None = None,
    watch: Callable[[Any], None] | None = None,
) -> None:
    """Serve ``app`` on ``sock`` until Ctrl+C or until ``watch`` sets the server's
    ``should_exit``; then everything that goes with it ends: the streams of open pages
    (``closing``), the beat (``stop``), the console at the daemon."""
    import uvicorn

    class Server(uvicorn.Server):
        def handle_exit(self, sig: int, frame: Any) -> None:
            closing.set()  # an open page has a request that otherwise never ends
            super().handle_exit(sig, frame)

    config = uvicorn.Config(
        app,
        log_level="warning",
        access_log=False,  # the login link carries the token
        server_header=False,
        date_header=False,
        proxy_headers=False,
        lifespan="off",
    )
    server = Server(config)
    threads: list[tuple[Callable[..., None], tuple[Any, ...]]] = []
    if control is not None:
        threads.append((read_terminal, (control.confirmations.typed, stop)))
    if watch is not None:
        threads.append((watch, (server,)))
    for target, args in threads:
        threading.Thread(target=target, args=args, daemon=True).start()
    try:
        server.run(sockets=[sock])
    finally:
        closing.set()
        stop.set()
        sock.close()
        if control is not None:
            with contextlib.suppress(Exception):  # the daemon notices the silence anyway
                control.link.call("close")


def home_page(args: argparse.Namespace) -> Callable[[], dict[str, Any]] | None:
    """What the home page shows (``web.home``). None, and then there is no such page, on another
    address than 127.0.0.1, and for another log than boundkeep's own: what it says about today
    comes from the log."""
    if args.unsafe_bind is not None or args.log:
        return None
    from boundkeep.web.home import HomeReader

    return HomeReader(paths.home_dir())


def cmd_web(args: argparse.Namespace) -> int:
    say = Say(args.lang)
    try:
        import uvicorn  # noqa: F401 - is it there at all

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
    if args.control:
        problem = control_refused(args)
        if problem is not None:
            console.err(f"boundkeep web --control: {problem}")
            return EXIT_USAGE
    if not 0 <= args.port <= 65535:
        console.err("boundkeep: --port must be between 0 and 65535")
        return EXIT_USAGE
    try:
        sock = _socket(host, args.port)
    except OSError as exc:
        console.err(f"boundkeep: cannot listen on {host}:{args.port}: {exc}")
        return EXIT_USAGE
    port = int(sock.getsockname()[1])
    control, editor = None, None
    stop = threading.Event()
    if args.control:
        control = start_control(port, stop, say=say)
        if control is None:
            stop.set()
            sock.close()
            return EXIT_USAGE
        from boundkeep.web.editor import PolicyEditor

        editor = PolicyEditor(
            paths.policy_file(), lambda step: console.out(f"... {step}"), words=say
        )
    index = LogIndex(args.log or paths.audit_log_file())
    index.refresh()
    gate = Gate()
    closing = threading.Event() if control is None else control.closing
    app = create_app(
        index, port=port, gate=gate, extra_host=extra, control=control, editor=editor,
        closing=closing, home=home_page(args), lang=say.lang,
    )  # fmt: skip
    link = f"http://{host_name(host)}:{port}/login?token={gate.token}"
    console.out(say("web-log" if control is None else "web-console", path=index.path))
    console.out(say("web-link", link=link))
    console.out(say("web-stop"))
    if args.open and control is not None and control.browser_driven:
        console.out(say("web-open-left-out"))
    elif args.open:
        webbrowser.open(link)
    run_server(app, sock, stop, closing=closing, control=control)
    return EXIT_OK
