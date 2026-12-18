"""The resident process without a window, and the way to stop it (spec §11 "一键启动与首页",
revision 75): what ``boundkeep app`` starts, what that leaves in ``serve.log``, and
``boundkeep stop``.

How it is started was measured on Windows 11 (docs/m7-plan.md §5): ``CREATE_NO_WINDOW`` shows no
window and lives on when the terminal that started it is closed; ``DETACHED_PROCESS`` opens a
terminal window. ``-E -P`` and boundkeep's own directory as the working directory keep a planted
``json.py`` out: without ``-P`` one in the current directory is run as the standard library's, and
with ``-P`` alone one that ``PYTHONPATH`` leads to.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, TextIO

from boundkeep import __version__, console, fsperm, install, paths, protocol, trust
from boundkeep.daemon.lifecycle import lock_held, process_alive, read_pid
from boundkeep.ipc import client as ipc_client
from boundkeep.ipc.endpoint import EndpointError, read_endpoint
from boundkeep.redact import redact_text
from boundkeep.settings_io import SettingsError

LOG_BYTES: Final = 256 * 1024  # one run writes at most this; a file this long is turned over
START_WAIT_S: Final = 10.0
STOP_WAIT_S: Final = 10.0
PING_TIMEOUT_S: Final = 2.0
TAIL_LINES: Final = 12
_CUT_OFF: Final = "... this run has written enough: nothing more goes into this file"
_CREATE_NO_WINDOW: Final = 0x08000000
EXIT_OK = 0
EXIT_PROBLEM = 1


# --------------------------------------------------------------------------------------------
# Asking
# --------------------------------------------------------------------------------------------


def ping(home: str, timeout_s: float = PING_TIMEOUT_S) -> dict[str, str] | None:
    """What the daemon of ``home`` says of itself (``key=value`` pairs), or None: none answers."""
    request_id = protocol.new_request_id()
    try:
        endpoint = read_endpoint(paths.endpoint_file(home))
        line = protocol.encode_request(protocol.EVENT_PING, {}, request_id)
        raw = ipc_client.call(endpoint, line, timeout_s=timeout_s)
        response = protocol.decode_response(raw, request_id)
    except (OSError, EndpointError, ipc_client.IpcError, protocol.ProtocolError):
        return None
    return status_fields(response.reason) if response.ok else None


def status_fields(status: str) -> dict[str, str]:
    """The ``key=value; key=value`` text of a ping as a dict. The first of a key counts, and
    nothing after ``config_dir``, whose value is a path (it comes last for that reason) or after
    the policy's error text."""
    head, mark, rest = status.partition("config_dir=")
    out: dict[str, str] = {}
    for part in head.split("; "):
        key, sep, value = part.partition("=")
        if sep and key not in out:
            out[key] = value
    if mark:
        out["config_dir"] = rest.partition("; policy error:")[0]
    if "; policy error:" in rest:
        out["policy_error"] = rest.partition("; policy error:")[2].strip()
    return out


# --------------------------------------------------------------------------------------------
# Starting
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Started:
    """The daemon answers (``status``), or it does not and ``tail`` is the end of its log."""

    status: dict[str, str] | None
    was_running: bool = False
    tail: tuple[str, ...] = ()


def serve_argv(home: str) -> list[str]:
    return [sys.executable, "-E", "-P", "-m", "boundkeep", "--home", home, "serve", "--background"]


def daemon_env(env: Mapping[str, str], home: str) -> dict[str, str]:
    """``env`` for the daemon, with one thing filled in: where the user-level install says that
    Claude Code's configuration is. A program started from an icon has no ``CLAUDE_CONFIG_DIR`` of
    a terminal, and without it the daemon builds no rules for that directory (threat model S13)."""
    out = dict(env)
    if out.get("CLAUDE_CONFIG_DIR"):
        return out
    found = recorded_config_dir(home)
    if found is not None:
        out["CLAUDE_CONFIG_DIR"] = found
    return out


def recorded_config_dir(home: str) -> str | None:
    """The directory of the user-level install when it is not ``~/.claude``; None otherwise."""
    try:
        records = install.load_manifest(paths.manifest_file(home))
    except (SettingsError, OSError):
        return None
    usual = os.path.join(os.path.expanduser("~"), ".claude")
    for record in records:
        directory = os.path.dirname(record.settings_path)
        if record.scope == "user" and not paths.same_file(directory, usual):
            return directory
    return None


def _open_log(home: str) -> int:
    """The log for the next run, opened for appending; one that is full is turned over first."""
    fsperm.ensure_private_dir(paths.log_dir(home))
    path = paths.serve_log_file(home)
    with contextlib.suppress(OSError):  # a file that cannot be turned over is appended to
        if os.path.getsize(path) >= LOG_BYTES:
            os.replace(path, f"{path}.1")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600)
    try:
        fsperm.ensure_private_file(path)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        os.write(fd, f"--- {stamp} boundkeep {__version__}: starting\n".encode())
    except BaseException:
        os.close(fd)
        raise
    return fd


def log_tail(home: str, since: int = 0) -> tuple[str, ...]:
    """The last lines of ``serve.log`` after byte ``since``, safe to print."""
    from boundkeep.cli import printable

    try:
        with open(paths.serve_log_file(home), "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            handle.seek(max(since, size - 16 * 1024))
            text = handle.read(16 * 1024).decode("utf-8", "replace")
    except OSError:
        return ()
    lines = [line for line in text.splitlines() if line.strip()]
    return tuple(printable(line, 300) for line in lines[-TAIL_LINES:])


def ensure_daemon(home: str, *, wait_s: float = START_WAIT_S) -> Started:
    """Use the daemon that answers, whoever started it; else start one without a window and wait
    for its answer. Raises ``OSError`` when the log or the process cannot be opened."""
    status = ping(home)
    if status is not None:
        return Started(status, was_running=True)
    fd = _open_log(home)
    try:
        since = os.fstat(fd).st_size
        child = subprocess.Popen(  # noqa: S603 - this interpreter, boundkeep's own command
            serve_argv(home),
            stdin=subprocess.DEVNULL,
            stdout=fd,
            stderr=fd,
            cwd=home,
            env=daemon_env(os.environ, home),
            creationflags=_CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
    finally:
        os.close(fd)
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        status = ping(home, timeout_s=1.0)
        if status is not None:
            return Started(status)
        if child.poll() is not None:
            # It gave up. Perhaps because another one was faster: that one answers then.
            status = ping(home)
            return Started(status, tail=() if status is not None else log_tail(home, since))
        time.sleep(0.1)
    return Started(None, tail=log_tail(home, since))


# --------------------------------------------------------------------------------------------
# What the background process writes
# --------------------------------------------------------------------------------------------


class Bounded:
    """A text stream that stops after ``limit`` bytes, with one line that says so. Whatever goes to
    the standard streams of a daemon nobody watches must not fill the disk."""

    def __init__(self, stream: TextIO, limit: int = LOG_BYTES) -> None:
        self._stream = stream
        self._left = limit

    def write(self, text: str) -> int:
        if self._left > 0:
            size = len(text.encode("utf-8", "replace"))
            if size <= self._left:
                self._left -= size
                self._stream.write(text)
            else:
                self._left = 0
                self._stream.write(f"\n{_CUT_OFF}\n")
        return len(text)

    def flush(self) -> None:
        self._stream.flush()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def background_report() -> Callable[[str], None]:
    """For ``serve --background``: bound the standard streams, and how the daemon reports there
    (with the time, secrets redacted). Python's own tracebacks are bounded too, not redacted: they
    hold places in the code and the text of an exception."""
    if sys.stdout is not None:
        sys.stdout = Bounded(sys.stdout)
    if sys.stderr is not None:
        sys.stderr = Bounded(sys.stderr)
    write = console.BackgroundErr()

    def report(text: str) -> None:
        try:
            safe = redact_text(text)
        except Exception:  # noqa: BLE001 - the daemon must not stop over a message
            safe = "(a message that could not be checked for secrets)"
        write(f"{time.strftime('%H:%M:%S')} {safe}")

    return report


# --------------------------------------------------------------------------------------------
# boundkeep stop
# --------------------------------------------------------------------------------------------

STOPPED_NOTE = (
    "Until a daemon runs again every tool call asks for confirmation; nothing is let through "
    "because of it. 'boundkeep app' or 'boundkeep serve' starts one."
)


def _by_hand(home: str, why: str) -> int:
    """The daemon cannot be asked to stop: say which process it is and leave it to the user."""
    console.err(f"boundkeep stop: {why}")
    pid = read_pid(paths.pid_file(home))
    if pid is None or not process_alive(pid):
        console.err("its process number is not known; look for it in the Task Manager")
        return EXIT_PROBLEM
    command = f"Stop-Process -Id {pid}" if sys.platform == "win32" else f"kill {pid}"
    console.err(f"to end it yourself (process {pid}): {command}")
    console.err(STOPPED_NOTE)
    return EXIT_PROBLEM


def cmd_stop(_args: argparse.Namespace) -> int:
    marker = trust.agent_environment()
    if marker is not None:
        console.err(
            f"boundkeep stop: refused inside a process Claude Code started ({marker} is set): "
            "stopping the daemon is a command for you, in your own terminal"
        )
        return EXIT_PROBLEM
    from boundkeep.web.link import DaemonLink, LinkError

    home = paths.home_dir()
    lock = paths.lock_file(home)
    if not lock_held(lock):
        console.out("no boundkeep daemon is running")
        return EXIT_OK
    try:
        answer = DaemonLink(home).call("stop")
    except LinkError as exc:
        if not lock_held(lock):  # it ended by itself meanwhile
            console.out("the boundkeep daemon is stopped")
            return EXIT_OK
        return _by_hand(home, f"the daemon cannot be asked to stop: {exc}")
    if answer.get("stopping") is not True:
        return _by_hand(home, "this daemon does not know how to stop itself (an older version?)")
    deadline = time.monotonic() + STOP_WAIT_S
    while lock_held(lock):
        if time.monotonic() >= deadline:
            return _by_hand(home, f"the daemon has not ended within {STOP_WAIT_S:g} seconds")
        time.sleep(0.1)
    console.out("the boundkeep daemon is stopped")
    console.out(STOPPED_NOTE)
    return EXIT_OK


def add_parser(sub: Any) -> None:
    p = sub.add_parser(
        "stop", help="stop the daemon, also one in the background (a command for you)"
    )
    p.set_defaults(func=cmd_stop)
