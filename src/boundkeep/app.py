"""``boundkeep app``: the daemon, the web console and its page with one double click (spec §11
"一键启动与首页", revision 75; docs/web-threat-model.md section 10). Windows only.

In order: the first setup, when there is no install yet (asked here, in the terminal, never on a
page); the daemon, in the background unless one answers already; the console, the very same as
``boundkeep web --control`` with the same checks and the same ``yes``; a window for the page. It
ends when the page has been closed for half a minute, when another console took its place, or with
its terminal window. The daemon goes on.

The page gets a browser started for it: a private window, without extensions, with a profile
directory that is new each time. Measured on Windows 11 (docs/m7-plan.md §5): a normal window with
a new profile signs into the Windows account by itself and writes the login link into the history;
in a private one there is no extension, and neither the token nor the port is anywhere in the
profile. A script that an agent left in another browser does not reach it.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import traceback
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Final

from boundkeep import background, console, fsperm, install, paths, settings_io, shortcut, trust
from boundkeep.apptext import LANGS, Say
from boundkeep.policy import (
    PolicyError,
    load_policy,
    set_mode,
    write_default_policy,
)
from boundkeep.settings_io import SettingsError

if TYPE_CHECKING:
    from boundkeep.web.control import Control
    from boundkeep.web.security import Gate

NAME: Final = "boundkeep app"
LOOK_S: Final = 2.0  # how often the open page is looked for
CLOSED_LOOKS: Final = 15  # no page for this many looks in a row: it was closed
LOGIN_LOOKS: Final = 30  # nobody logged in after this many looks: the window did not open
LAST_WORD_S: Final = 4.0  # the page still gets to show why this console is over
_TRIES: Final = 3
_PROGRAM_FILES: Final = (
    "905E63B6-C1BF-494E-B29C-65B732D3D21A",
    "7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E",  # the one for 32-bit programs, where Edge is
)
_PROFILE_NAME: Final = re.compile(r"[0-9a-f]{16}(\.old)?")
_BROWSERS: Final = (
    (("Microsoft", "Edge", "Application", "msedge.exe"), "--inprivate"),
    (("Google", "Chrome", "Application", "chrome.exe"), "--incognito"),
)
_REPARSE_POINT: Final = 0x400
EXIT_OK = 0
EXIT_PROBLEM = 1


def add_parser(sub: Any) -> None:
    p = sub.add_parser(
        "app",
        help="open boundkeep: protection in the background and its page in a window (Windows)",
    )
    p.add_argument(
        "--shortcut",
        action="store_true",
        help="only put an icon that does this on the desktop and into the start menu",
    )
    p.add_argument(
        "--lang", choices=LANGS, help="the language (default: the display language of Windows)"
    )
    p.set_defaults(func=cmd_app)


# --------------------------------------------------------------------------------------------
# The terminal
# --------------------------------------------------------------------------------------------


def _answer(question: str) -> str | None:
    """One line typed by the user; None at the end of the input or after Ctrl+C."""
    try:
        return input(question).strip()
    except (EOFError, KeyboardInterrupt):
        return None


def _yes(question: str) -> bool:
    return (_answer(question) or "").lower() == "yes"


def _one_or_two(say: Say, question: str) -> int | None:
    console.out("")
    console.out(say(question))
    for _ in range(_TRIES):
        answer = _answer(say("setup-choice"))
        if answer is None:
            return None
        if answer in ("", "1", "2"):
            return int(answer or "1")
        console.out(say("setup-choice-bad"))
    return None


def _console_processes() -> set[int]:
    """The processes attached to this console; empty when there is none, or not on Windows."""
    if sys.platform != "win32":
        return set()
    kernel32 = ctypes.WinDLL("kernel32")
    buffer = (ctypes.c_uint32 * 64)()
    count = int(kernel32.GetConsoleProcessList(buffer, 64))
    return set(buffer[:count]) if 0 < count <= 64 else set()


def _program_of(pid: int) -> str | None:
    if sys.platform != "win32":
        return None
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    handle = kernel32.OpenProcess(0x1000, 0, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        text = ctypes.create_unicode_buffer(32768)
        size = ctypes.c_uint32(len(text))
        if not kernel32.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size)):
            return None
        return text.value
    finally:
        kernel32.CloseHandle(handle)


def window_is_ours() -> bool:
    """Does the terminal window close with this process (it was opened by the icon)? Then nobody but
    this process, and the ``python.exe`` of a virtual environment that started it, uses it."""
    others = _console_processes() - {os.getpid()}
    if not others:
        return sys.platform == "win32"
    parent = os.getppid()
    if others != {parent}:
        return False
    program = _program_of(parent)
    return program is not None and paths.same_file(program, sys.executable)


# --------------------------------------------------------------------------------------------
# The first setup
# --------------------------------------------------------------------------------------------


def _folder(say: Say) -> str | None:
    """The folder to protect, as typed (quotes around it are fine). The current directory is not
    offered: started from the icon it means nothing."""
    try:
        everywhere = install.resolve_settings_path("user", cwd="", env=os.environ)
    except SettingsError:  # an unusable CLAUDE_CONFIG_DIR: nothing to mistake the folder for
        everywhere = ""
    for _ in range(_TRIES):
        answer = _answer(say("setup-folder"))
        if answer is None:
            return None
        folder = os.path.expanduser(answer.strip('"').strip())
        if not folder or not os.path.isabs(folder) or not os.path.isdir(folder):
            console.out(say("setup-folder-bad"))
            continue
        folder = os.path.abspath(folder)
        settings = install.resolve_settings_path("project", cwd=folder, env=os.environ)
        if everywhere and paths.same_file(settings, everywhere):
            console.out(say("setup-folder-home"))
            continue
        return folder
    return None


def first_setup(home: str, say: Say) -> int:
    """Ask, show what will be written, and after a ``yes`` write the policy with its mode and then
    install the hooks, in this order: the other way round they would enforce at once. The hooks are
    installed by ``init``, with its self check, its copy and its way back."""
    from boundkeep import cli

    console.out(say("setup-intro"))
    where = _one_or_two(say, "setup-scope")
    folder = _folder(say) if where == 2 else None
    if where is None or (where == 2 and folder is None):
        console.out(say("setup-none"))
        return EXIT_PROBLEM
    approval = _one_or_two(say, "setup-approval")
    if approval is None:
        console.out(say("setup-none"))
        return EXIT_PROBLEM

    policy_path = paths.policy_file(home)
    have_policy = os.path.lexists(policy_path)
    if have_policy:
        try:
            mode: str = load_policy(policy_path, home=os.path.expanduser("~")).mode
        except PolicyError as exc:
            console.err(say("setup-policy-bad", error=exc, path=policy_path))
            return EXIT_PROBLEM
        console.out("")
        console.out(say("setup-mode-kept", path=policy_path, mode=say(f"mode-{mode}")))
    else:
        start = _one_or_two(say, "setup-mode")
        if start is None:
            console.out(say("setup-none"))
            return EXIT_PROBLEM
        mode = "audit-only" if start == 1 else "enforce"

    scope = ["--scope", "user"] if folder is None else ["--project-dir", folder]
    argv = ["init", *scope, *(["--web-approval"] if approval == 1 else [])]
    try:
        settings = install.resolve_settings_path(
            "user" if folder is None else "project", cwd=folder or "", env=os.environ
        )
        settings_io.load_settings(settings)  # what init would refuse is better said now
    except (SettingsError, ValueError) as exc:
        console.err(f"{NAME}: {exc}")
        console.out(say("setup-none"))
        return EXIT_PROBLEM
    console.out("")
    console.out(say("setup-files", settings=settings, home=home, mode=say(f"mode-{mode}")))
    if not _yes(say("setup-yes")):
        console.out(say("setup-none"))
        return EXIT_PROBLEM

    console.out("")
    if not have_policy:
        try:
            fsperm.ensure_private_dir(home)
            write_default_policy(policy_path)
            if mode == "audit-only":
                set_mode(policy_path, "audit-only")
            fsperm.ensure_private_file(policy_path)
        except (OSError, PolicyError) as exc:
            console.err(f"{NAME}: {exc}")
            return EXIT_PROBLEM
    args = cli.build_parser().parse_args(argv)
    args.next_steps = False  # this command takes them itself
    if cli.cmd_init(args) != cli.EXIT_OK:
        console.err(say("setup-failed"))
        return EXIT_PROBLEM
    console.out("")
    console.out(say("setup-done"))
    return EXIT_OK


# --------------------------------------------------------------------------------------------
# The page's window
# --------------------------------------------------------------------------------------------


def find_browser() -> tuple[str, str] | None:
    """(program, its option for a private window): Edge, else Chrome, by where an administrator
    installs them. Neither ``PATH`` nor the user's own folders are looked at: what an agent can
    write there must not get the login link."""
    roots = [path for path in map(shortcut._system_folder, _PROGRAM_FILES) if path]
    for parts, private in _BROWSERS:
        for root in roots:
            program = os.path.join(root, *parts)
            if os.path.isfile(program):
                return program, private
    return None


def browser_argv(program: str, private: str, profile: str, link: str) -> list[str]:
    return [
        program,
        f"--app={link}",
        f"--user-data-dir={profile}",
        private,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--window-size=1180,860",
    ]


def _is_link(path: str) -> bool:
    """A symbolic link or a junction (``islink`` does not count those)."""
    found = os.lstat(path)
    attributes = getattr(found, "st_file_attributes", 0)
    return stat.S_ISLNK(found.st_mode) or bool(attributes & _REPARSE_POINT)


def clear_profiles(home: str) -> None:
    """Delete the profile directories of earlier starts: what has such a name, nothing else, and
    nothing behind a link. One that a browser still uses cannot be renamed, and stays until the
    next time. Never raises."""
    directory = paths.browser_dir(home)
    try:
        names = [] if _is_link(directory) else os.listdir(directory)
    except OSError:
        return
    for name in names:
        path = os.path.join(directory, name)
        with contextlib.suppress(OSError):
            if _PROFILE_NAME.fullmatch(name) is None or _is_link(path):
                continue
            gone = path if name.endswith(".old") else f"{path}.old"
            if gone != path:
                os.rename(path, gone)
            shutil.rmtree(gone, onerror=_writable)


def _writable(remove: Callable[[str], Any], path: str, _why: object) -> None:
    """``rmtree`` met a read-only file: once more after taking that away."""
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IWRITE)
        remove(path)


def open_window(home: str, browser: tuple[str, str], link: str) -> subprocess.Popen[bytes]:
    """The page in a window of a browser started for it. Raises ``OSError``."""
    fsperm.ensure_private_dir(home)
    fsperm.ensure_private_dir(paths.browser_dir(home))
    clear_profiles(home)
    profile = os.path.join(paths.browser_dir(home), secrets.token_hex(8))
    os.mkdir(profile)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("BOUNDKEEP", "PYTHON"))}
    return subprocess.Popen(  # noqa: S603 - an installed browser, boundkeep's own address
        browser_argv(*browser, profile, link),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
        cwd=home,
    )


class Watch:
    """Opens the window once the server listens, and ends the server when there is no page any more.
    Everything is counted in looks, not with the clock, which goes on while the computer sleeps."""

    def __init__(
        self,
        say: Say,
        control: Control,
        gate: Gate,
        stop: threading.Event,
        show: Callable[[], object],
        *,
        look_s: float = LOOK_S,
    ) -> None:
        self.say, self.control, self.gate, self.stop, self.show = say, control, gate, stop, show
        self.look_s = look_s
        self.result = EXIT_OK

    def __call__(self, server: Any) -> None:
        try:
            self.result = self._run()
        except Exception as exc:  # noqa: BLE001 - must not leave a server nobody can end
            console.err(f"{NAME}: {type(exc).__name__}")
            self.result = EXIT_PROBLEM
        finally:
            self.control.closing.set()
            server.should_exit = True

    def _run(self) -> int:
        try:
            self.show()
        except OSError as exc:
            console.err(self.say("window-failed", error=exc))
            return EXIT_PROBLEM
        looks = away = 0
        while not self.stop.wait(self.look_s):
            over = self.control.over
            if over is not None:
                key = f"over-{over}" if over in ("replaced", "silent") else "over-unknown"
                console.out(self.say(key))
                self.stop.wait(LAST_WORD_S * self.look_s / LOOK_S)
                return EXIT_OK
            if not self.gate.logged_in:
                looks += 1
                if looks >= LOGIN_LOOKS:
                    console.err(self.say("window-none"))
                    return EXIT_PROBLEM
                continue
            away = 0 if self.control.pages else away + 1
            if away >= CLOSED_LOOKS:
                console.out(self.say("page-closed"))
                return EXIT_OK
        return EXIT_OK


# --------------------------------------------------------------------------------------------
# The command
# --------------------------------------------------------------------------------------------


def make_icons(home: str, say: Say) -> int:
    try:
        made = shortcut.create(home, shortcut.icon_folders())
    except shortcut.ShortcutError as exc:
        console.err(say("icon-failed", error=exc))
        return EXIT_PROBLEM
    for path in made:
        console.out(say("icon-made", path=path))
    console.out(say("icon-use"))
    return EXIT_OK


def _start_daemon(home: str, say: Say) -> dict[str, str] | None:
    """What the daemon says of itself, or None (already printed)."""
    try:
        started = background.ensure_daemon(home)
    except OSError as exc:
        console.err(say("daemon-cannot", error=exc))
        return None
    if started.status is None:
        console.err(say("daemon-failed", log=paths.serve_log_file(home)))
        for line in started.tail:
            console.err(f"  {line}")
        console.err(say("daemon-failed-note"))
        return None
    mode = "audit-only" if started.status.get("mode") == "audit-only" else "enforce"
    key = "daemon-there" if started.was_running else "daemon-started"
    console.out(say(key, mode=say(f"mode-{mode}")))
    return started.status


def _in_use(status: dict[str, str]) -> bool:
    """A console is open, not locked for good, and its page reports (a daemon of before revision 75
    does not say). Asked before this one registers, because the daemon drops the old one right
    then: a double click too many must not cost an unlocked page."""
    return status.get("web_console") in ("open", "unlocked") and status.get("web_page") != "no"


def _run(home: str, say: Say) -> int:
    from boundkeep.web import command

    try:
        import uvicorn  # noqa: F401 - is it there at all

        from boundkeep.web.app import create_app
        from boundkeep.web.logindex import LogIndex
        from boundkeep.web.security import Gate
    except ImportError:
        console.err(say("no-web"))
        return EXIT_PROBLEM
    try:
        installed = install.load_manifest(paths.manifest_file(home))
    except (SettingsError, OSError) as exc:
        console.err(say("manifest-bad", error=exc))
        return EXIT_PROBLEM
    if not installed and first_setup(home, say) != EXIT_OK:
        return EXIT_PROBLEM
    status = _start_daemon(home, say)
    if status is None:
        return EXIT_PROBLEM
    if _in_use(status) and not _yes(say("console-in-use")):
        console.out(say("console-kept"))
        return EXIT_OK
    browser = find_browser()
    if browser is None:
        console.out(say("no-browser"))
        from boundkeep import cli

        argv = ["web", "--control", "--open", "--lang", say.lang]
        return command.cmd_web(cli.build_parser().parse_args(argv))
    try:
        sock = command._socket("127.0.0.1", 0)
    except OSError as exc:
        console.err(say("cannot-listen", error=exc))
        return EXIT_PROBLEM
    port = int(sock.getsockname()[1])
    stop = threading.Event()
    control = command.start_control(port, stop, name=NAME, new_window=True, say=say)
    if control is None:
        stop.set()
        sock.close()
        return EXIT_PROBLEM
    from boundkeep.web.editor import PolicyEditor
    from boundkeep.web.home import HomeReader

    editor = PolicyEditor(
        paths.policy_file(home), lambda step: console.out(f"... {step}"), words=say
    )
    index = LogIndex(paths.audit_log_file(home))
    index.refresh()
    gate = Gate()
    app = create_app(
        index, port=port, gate=gate, control=control, editor=editor, home=HomeReader(home),
        lang=say.lang,
    )  # fmt: skip
    link = f"http://127.0.0.1:{port}/login?token={gate.token}"
    console.out(say("window-open"))
    watch = Watch(say, control, gate, stop, lambda: open_window(home, browser, link))
    with contextlib.suppress(KeyboardInterrupt):  # the server has ended in good order by then
        command.run_server(app, sock, stop, closing=control.closing, control=control, watch=watch)
    clear_profiles(home)
    console.out(say("protected-still"))
    return watch.result


def cmd_app(args: argparse.Namespace) -> int:
    say = Say(args.lang)
    if sys.platform != "win32":
        console.err(say("windows-only"))
        return EXIT_PROBLEM
    marker = trust.agent_environment()
    if marker is not None:
        console.err(say("in-claude-code", marker=marker))
        return EXIT_PROBLEM
    home = paths.home_dir()
    if args.shortcut:
        return make_icons(home, say)
    if not trust._stdin_is_tty():
        console.err(say("no-terminal"))
        return EXIT_PROBLEM
    try:
        result = _run(home, say)
    except Exception:  # noqa: BLE001 - shown, and the window stays until it was read
        traceback.print_exc()
        result = EXIT_PROBLEM
    if result != EXIT_OK and window_is_ours():
        _answer(say("press-enter"))  # the window, and what went wrong in it, would be gone
    return result
