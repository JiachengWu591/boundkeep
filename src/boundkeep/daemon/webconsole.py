"""The web console as the resident process sees it (spec §7 "网页审批", §11 "Web 控制台的写操作",
revisions 70 and 71; threats in docs/web-threat-model.md).

``boundkeep web --control`` is a process of its own that talks to this one over the local IPC
(``protocol.EVENT_CONSOLE``, with the console key). What must not depend on that process lives
here, in memory only:

* **the lock**: a browser- or desktop-class tool call in ANY session locks the console before the
  call is answered, and a locked console can never be unlocked again (a new one has another port,
  so another origin). So does a call nobody could read. Any other MCP tool that nobody vouched
  for puts the lock back on as the user's own button does: a new code opens it again. Every lock,
  unlock, open and close changes ``epoch``; a write carries the epoch it was prepared under and
  is refused when it is not the current one;
* **the questions**: an ``ask`` of an unlocked console is remembered, matched to the
  PermissionRequest hook of the same call, shown on the page and answered at most once, to the
  hook process that is waiting for it. A hook that stops polling (the user answered in Claude
  Code, or it died) takes its question and any answer with it;
* **what has not finished**: calls of the tools that lock, seen at PreToolUse without their
  PostToolUse. One of them may be a click that waits for the user's approval, so the console is
  not opened or unlocked over them without the user's word.

Nothing here raises for bad input, writes to disk (the log goes through a callback) or knows about
HTTP. Every public method takes the one lock; ``clock`` and ``now`` are for tests.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from boundkeep import protocol
from boundkeep.daemon.pipeline import ConsoleView, Decision
from boundkeep.policy.schema import mcp_declared_read_only
from boundkeep.redact import redact_obj
from boundkeep.session.facts import is_taint_source

# What in a tool name means "this tool can act in the user's browser or on the desktop": these
# anywhere in it (``browsermcp``, ``chromedevtools``) ...
BROWSER_PARTS: Final = (
    "chrome", "browser", "firefox", "msedge", "safari", "playwright", "puppeteer", "selenium",
    "webdriver", "devtools", "computer", "desktop", "applescript", "osascript", "autohotkey",
    "xdotool", "uiautomation", "appium",
)  # fmt: skip
# ... and these as a word of it, since they are part of other words (``knowledge``, ``ClickHouse``)
BROWSER_WORDS: Final = frozenset({
    "edge", "cdp", "click", "mouse", "keyboard", "keypress", "keystroke", "keystrokes", "hotkey",
    "hotkeys", "multiselect", "screenshot", "screenshots", "webview", "rpa",
})  # fmt: skip
# ... and whole servers that work a desktop or a page through tools called ``Type`` or ``Move``
# (compared without what separates words: ``windows-mcp``, ``Windows_MCP``)
BROWSER_SERVERS: Final = ("windowsmcp", "peekaboo", "claudepreview")
# ... or type into, or read, the terminal where the code is typed
TERMINAL_PARTS: Final = ("terminal", "tmux", "iterm")
KIND_BROWSER: Final = "browser"
KIND_TERMINAL: Final = "terminal"
KIND_UNKNOWN: Final = "unknown"  # an MCP tool none of this says anything about

TICK_S: Final = 0.5  # how often the daemon calls ``tick``
# The console closes when the web process has not reported for this many ticks. Not measured with
# the clock: that one goes on while the computer sleeps (``GetTickCount64``), and no process can
# report then, so every console was over after a sleep of ten seconds (spec §11, revision 75).
WEB_SILENT_TICKS: Final = 20
ENDED_KEPT: Final = 20  # consoles that are over and can still be told why
PAGE_SILENT_S: Final = 10.0  # the approval page too, or a question goes to the terminal only
HOOK_SILENT_S: Final = 3.0  # a hook that has not polled for this long is gone, with its question
MIN_SHOWN_S: Final = 1.0  # an answer sooner than this after the page got the content is refused
ASK_KEPT_S: Final = 600.0
TERMINAL_CALL_S: Final = 600.0  # a terminal call without a PostToolUse counts this long
MAX_WAITING: Final = 8
MAX_WAITING_PER_SESSION: Final = 4
REFUSALS_IN_A_ROW: Final = 3
REFUSED_PAUSE_S: Final = 600.0
MAX_INPUT_CHARS: Final = 8000
MAX_ITEM_BYTES: Final = 56 * 1024  # what one answer over the IPC can hold (64 KiB in all)
_MAX_ASKS: Final = 64
_MAX_RUNNING: Final = 256
_HISTORY: Final = 20
_MAX_NAMED: Final = 30  # servers (or tools) named in the terminal before a code is typed
_UNREAD: Final = "calls that were not readable"

# Tools whose dialog is a question to fill in, not a yes or no
NEEDS_USER_INPUT: Final = frozenset({"AskUserQuestion", "ExitPlanMode"})
# An ask that is not a review's answer: nobody looked at the call
NOT_REVIEWED: Final = frozenset({"timeout", "timeout-llm", "busy", "policy-invalid"})

BLOCK_TEXT: Final[dict[str, str]] = {
    "not-reviewed": "boundkeep did not finish reviewing it",
    "unanalysed": "boundkeep could not read all of it",
    "own": "it touches boundkeep or the Claude Code settings that hold its hooks",
    "needs-you": "it is a question to answer, not a yes or no",
    "secret": "part of it looks like a secret and would be hidden on the page",
    "too-long": f"it is longer than {MAX_INPUT_CHARS} characters",
    "queue-full": "too many questions are waiting already",
    "refused": "you refused this session several times in a row",
    "ambiguous": "two identical calls were waiting at the same time",
}

# The reason of a gray call quotes what the parser could not settle, so the agent's own words; on
# the page those are in ``gray_reasons``, under a label that says so.
GRAY_WHY: Final = "no rule of the policy decides this call"

_ID = re.compile(r"[0-9a-f]{32}")
_ELIDED = re.compile(r"<elided \d+ chars>")
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_SHOWN = 200


def tool_words(name: str) -> frozenset[str]:
    """The words of a tool name, lower case: split where a character is neither a letter nor a
    digit, and each part again where the case changes (``MicrosoftEdge``, ``doubleClick``); but
    ``ClickHouse`` is one word, the database."""
    words: set[str] = set()
    for part in re.split(r"[^A-Za-z0-9]+", name):
        if part.lower() == "clickhouse":
            continue
        if part:
            words.add(part.lower())
            words.update(piece.lower() for piece in _CAMEL.findall(part))
    return frozenset(words)


@dataclass(frozen=True)
class Tools:
    """What the policy says about tools and the console (spec §11, revision 71)."""

    lock: tuple[str, ...] = ()  # ``web_console.lock_tools``
    no_lock: tuple[str, ...] = ()  # ``web_console.no_lock_tools``
    read_only: tuple[str, ...] = ()  # ``mcp_read_only``

    def vouched(self, name: str) -> bool:
        """The user says this tool cannot reach the browser or the desktop. Nobody needs to say
        it of Claude Code's own tools."""
        return not name.startswith("mcp__") or mcp_declared_read_only(
            name, (*self.no_lock, *self.read_only)
        )


def _works_a_browser(name: str) -> bool:
    """Does the name say that this tool can act in a browser or on the desktop?"""
    low = name.lower()
    if any(part in low for part in BROWSER_PARTS) or tool_words(name) & BROWSER_WORDS:
        return True
    squeezed = re.sub(r"[^a-z0-9]+", "", low)
    return any(server in squeezed for server in BROWSER_SERVERS)


def tool_kind(name: object, tools: Tools = Tools()) -> str | None:  # noqa: B008 - frozen
    """``browser`` for a tool that can act in a browser or on the desktop (by the words of its
    name, or because the policy's ``web_console.lock_tools`` lists it), ``terminal`` for one that
    can type into a terminal, ``unknown`` for any other MCP tool the policy does not vouch for,
    else None. A list of names is never complete, so what is not known counts (spec §11, revision
    71). Words mistake some names (``get_screenshot`` of a drawing program): a tool that
    ``no_lock_tools`` names in full, without ``*``, is taken at the user's word."""
    if not isinstance(name, str) or not name:
        return None
    if is_taint_source(name, tools.lock):
        return KIND_BROWSER
    if name not in tools.no_lock and _works_a_browser(name[:1000]):
        return KIND_BROWSER
    if any(part in name[:1000].lower() for part in TERMINAL_PARTS):
        return KIND_TERMINAL
    return None if tools.vouched(name) else KIND_UNKNOWN


def by_server(names: Iterable[str]) -> list[str]:
    """``names`` as a short list: several tools of one MCP server as ``mcp__server__* (3 tools)``,
    so that no number of them hides another server."""
    servers: dict[str, list[str]] = {}
    for name in names:
        parts = name.split("__", 2)
        mcp = len(parts) == 3 and parts[0] == "mcp"
        servers.setdefault(f"mcp__{parts[1]}__*" if mcp else name, []).append(name)
    return [
        tools[0] if len(tools) == 1 else f"{server} ({len(tools)} tools)"
        for server, tools in servers.items()
    ]


def input_hash(tool_input: object) -> str | None:
    """SHA-256 of ``tool_input`` as JSON with sorted keys; None when it is not JSON."""
    try:
        text = json.dumps(tool_input, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        return None
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _text(value: object, limit: int = _SHOWN) -> str:
    return value[:limit] if isinstance(value, str) else ""


def call_key(event: Mapping[str, Any]) -> tuple[str, ...] | None:
    """What a PreToolUse and the PermissionRequest of the same call have in common (measured,
    docs/hook-behavior.md): session, prompt, sub-agent, working directory, tool and input. None
    when the event has no session or no usable input."""
    session, tool = event.get("session_id"), event.get("tool_name")
    digest = input_hash(event.get("tool_input"))
    if not isinstance(session, str) or not session or not isinstance(tool, str) or digest is None:
        return None
    cwd = event.get("cwd")
    return (
        session,
        _text(event.get("prompt_id"), 1000),
        _text(event.get("agent_id"), 1000),
        os.path.normcase(cwd) if isinstance(cwd, str) else "",
        tool,
        digest,
    )


def _has_elided(value: object) -> bool:
    if isinstance(value, str):
        return _ELIDED.fullmatch(value) is not None
    if isinstance(value, Mapping):
        return any(_has_elided(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_elided(item) for item in value)
    return False


def page_block(event: Mapping[str, Any], decision: Decision) -> str | None:
    """Why this question is only asked in Claude Code (a key of ``BLOCK_TEXT``), or None."""
    if decision.decided_by in NOT_REVIEWED:
        return "not-reviewed"
    if decision.web_block is not None:
        return decision.web_block
    if event.get("tool_name") in NEEDS_USER_INPUT:
        return "needs-you"
    tool_input = event.get("tool_input")
    try:
        size = len(json.dumps(tool_input, ensure_ascii=False))
    except (TypeError, ValueError, RecursionError):
        return "too-long"
    if size > MAX_INPUT_CHARS or _has_elided(tool_input):
        return "too-long"
    try:
        hidden = redact_obj(tool_input) != tool_input
    except Exception:  # noqa: BLE001 - what cannot be checked for secrets is not shown
        hidden = True
    return "secret" if hidden else None


@dataclass(frozen=True)
class Ask:
    """One ``ask`` the daemon answered, until its call runs, is given up, or is too old."""

    key: tuple[str, ...]
    tool_use_id: str
    sha256: str
    view: Mapping[str, Any]  # what the page shows
    since: float


@dataclass
class Item:
    """One question on the page: one waiting hook process."""

    ref: str  # the page's name for it; the hook's own id never leaves this process
    ask: Ask
    since: float
    at: str
    last_poll: float
    shown_at: float | None = None
    verdict: str | None = None


@dataclass
class Running:
    """A browser-class, terminal-class or unknown tool's call not yet seen to finish."""

    number: int  # in the order they were seen
    kind: str
    tool: str
    session: str
    cwd: str
    since: float
    at: str
    digest: str | None = None  # of its input, when that was seen


@dataclass
class _Console:
    """The one open console."""

    ident: str
    port: int
    silent: int = 0  # ticks since the web process reported
    page_at: float | None = None
    unlocked: bool = False
    locked: str | None = None
    # the last time an unknown MCP tool put the lock back on: why, and the ``epoch``'s number
    relocked: dict[str, Any] | None = None
    terminal_only: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=5))


class WebConsole:
    def __init__(
        self,
        log: Callable[[dict[str, Any]], bool],
        *,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], str] = lambda: "",
    ) -> None:
        """``log`` appends one audit record and says whether it was written."""
        self._log = log
        self._clock = clock
        self._now = now
        self._mutex = threading.RLock()
        self._boot = secrets.token_hex(8)
        self._started = clock()
        self._turn = 0
        self._console: _Console | None = None
        # consoles that are over, by id: ``replaced``, ``silent`` or ``closed``
        self._ended: dict[str, str] = {}
        self._asks: dict[tuple[str, ...], Ask] = {}
        self._matched: set[tuple[str, ...]] = set()
        self._items: dict[str, Item] = {}  # by the hook process's id
        self._running: dict[str, Running] = {}
        self._finished: deque[str] = deque(maxlen=_MAX_RUNNING)  # their names in ``_running``
        # Since this process started: tools that put the lock back on (until an unlock: the
        # terminal named them before the code was typed) ...
        self._unknown: dict[str, None] = {}
        # ... and browser-class ones with how often and when last: what such a call left in the
        # browser itself, not in a page, reaches a new console on another port as well
        self._browser_used: dict[str, tuple[int, str]] = {}
        self._running_seen = 0  # the number of the last one
        self._running_lost = 0  # the last number that was dropped: more than are remembered
        self._terminal_seq = 0
        self._refused: dict[str, tuple[int, float]] = {}  # session -> (in a row, paused until)
        self._history: deque[dict[str, Any]] = deque(maxlen=_HISTORY)

    # -- state -------------------------------------------------------------------------------

    @property
    def epoch(self) -> str:
        return f"{self._boot}.{self._turn}"

    def view(self) -> ConsoleView | None:
        """What the decision pipeline needs to know: the open console's port; None when no console
        is open."""
        with self._mutex:
            self._expire()
            console = self._console
            if console is None:
                return None
            return ConsoleView(port=console.port)

    def status(self) -> str:
        with self._mutex:
            self._expire()
            console = self._console
            if console is None:
                return "closed"
            if console.locked is not None:
                return "locked"
            return "unlocked" if console.unlocked else "open"

    def page(self) -> str:
        """Is the approval page of the open console reporting: ``yes`` or ``no``; ``-`` without a
        console."""
        with self._mutex:
            self._expire()
            console = self._console
            if console is None:
                return "-"
            at = console.page_at
            return "yes" if at is not None and self._clock() - at <= PAGE_SILENT_S else "no"

    def _expire(self) -> None:
        console = self._console
        if console is not None and console.silent >= WEB_SILENT_TICKS:
            self._close("the web process stopped", "silent")

    def _accepting(self) -> bool:
        console = self._console
        return console is not None and console.unlocked and console.locked is None

    def tick(self) -> None:
        """Upkeep, every ``TICK_S``: a silent web process, silent hooks, old records."""
        with self._mutex:
            if self._console is not None:
                self._console.silent += 1
            self._expire()
            self._sweep()

    def _sweep(self) -> None:
        now = self._clock()
        for ident, item in list(self._items.items()):
            if now - item.last_poll > HOOK_SILENT_S:
                self._end(ident, "elsewhere")
        for key, ask in list(self._asks.items()):
            if now - ask.since > ASK_KEPT_S:
                self._drop_ask(key)
        for run, call in list(self._running.items()):
            if call.kind == KIND_TERMINAL and now - call.since > TERMINAL_CALL_S:
                del self._running[run]

    # -- the console process -----------------------------------------------------------------

    def open(self, port: int) -> dict[str, Any]:
        """A console process started: it becomes THE console, an earlier one is closed."""
        with self._mutex:
            if self._console is not None:
                self._close("another console was started", "replaced")
            self._turn += 1
            self._console = _Console(secrets.token_hex(16), port)
            self._log({"event": "console", "action": "open", "port": port})
            last = max((at for _count, at in self._browser_used.values()), default=None)
            return {
                "console": self._console.ident,
                "browser_used": by_server(self._browser_used)[:_MAX_NAMED],
                "browser_used_at": last,
                **self._state(),
            }

    def _state(self) -> dict[str, Any]:
        self._sweep()
        console = self._console
        assert console is not None
        browser = [call for call in self._running.values() if call.kind != KIND_TERMINAL]
        unknown = by_server(self._unknown)
        return {
            "epoch": self.epoch,
            "unlocked": console.unlocked,
            "locked": console.locked,
            "relocked": console.relocked,
            "unknown_tools": unknown[:_MAX_NAMED],
            "unknown_more": max(0, len(unknown) - _MAX_NAMED),
            "waiting": len(self._items),
            "running": [
                {"tool": c.tool, "session": c.session, "cwd": c.cwd, "at": c.at}
                for c in browser[:20]
            ],
            "running_more": max(0, len(browser) - 20),
            "running_lost": self._running_lost > 0,
            # a yes to what is listed and counted here is a yes up to this number
            "running_upto": max([self._running_lost, *(c.number for c in browser)]),
            "terminal_seq": self._terminal_seq,
            "terminal_running": sum(c.kind == KIND_TERMINAL for c in self._running.values()),
            "uptime_s": round(self._clock() - self._started, 1),
        }

    def _mine(self, ident: object) -> _Console | None:
        """The open console when ``ident`` is its id (and it is now known to be alive)."""
        self._expire()
        console = self._console
        if console is None or not isinstance(ident, str):
            return None
        if not secrets.compare_digest(ident.encode("utf-8", "replace"), console.ident.encode()):
            return None
        console.silent = 0
        return console

    def _gone(self, ident: object) -> dict[str, Any]:
        """The answer to a console that is not (or no longer) the open one, with the reason when
        this process knows it; ``unknown``: most likely an earlier run of the daemon opened it."""
        why = self._ended.get(ident) if isinstance(ident, str) else None
        return {"gone": True, "why": why or "unknown"}

    def state(self, ident: object) -> dict[str, Any]:
        with self._mutex:
            if self._mine(ident) is None:
                return self._gone(ident)
            return self._state()

    def close(self, ident: object) -> dict[str, Any]:
        with self._mutex:
            if self._mine(ident) is None:
                return self._gone(ident)
            self._close("stopped", "closed")
            return {"closed": True}

    def _close(self, why: str, how: str) -> None:
        """``why`` is for the audit log, ``how`` for the console itself (``_gone``)."""
        self._turn += 1
        self._end_all("closed")
        if self._console is not None:
            self._ended[self._console.ident] = how
            while len(self._ended) > ENDED_KEPT:
                del self._ended[next(iter(self._ended))]
        self._console = None
        self._log({"event": "console", "action": "close", "reason": why})

    def _end_all(self, why: str) -> None:
        for ident in list(self._items):
            self._end(ident, why)
        self._asks.clear()
        self._matched.clear()

    def _lock(self, why: str, tool: str, session: str) -> None:
        console = self._console
        if console is None or console.locked is not None:
            return
        console.locked, console.unlocked = why, False
        self._turn += 1
        self._end_all("locked")
        self._log(
            {
                "event": "console",
                "action": "lock",
                "reason": why,
                "tool_name": tool,
                "session_id": session,
            }
        )

    def _step_back(self, why: str, tool: str, session: str) -> None:
        """An MCP tool nobody vouched for was used (spec §11, revision 71). It may be able to work
        the browser or the desktop, so the lock goes back on, as with the user's own button."""
        if len(self._unknown) < _MAX_RUNNING:
            self._unknown[tool] = None
        console = self._console
        if console is None or not console.unlocked:
            return
        console.unlocked = False
        self._turn += 1
        console.relocked = {"why": why, "turn": self._turn}
        self._end_all("locked")
        self._log(
            {
                "event": "console",
                "action": "relock",
                "reason": why,
                "tool_name": tool,
                "session_id": session,
            }
        )

    def relock(self, ident: object) -> dict[str, Any]:
        """The user's own "Lock" button: the questions go back to Claude Code; this console may be
        unlocked again, with a new code."""
        with self._mutex:
            console = self._mine(ident)
            if console is None:
                return self._gone(ident)
            console.relocked = None
            if console.unlocked:
                console.unlocked = False
                self._turn += 1
                self._end_all("locked")
                self._log({"event": "console", "action": "relock", "reason": "by the user"})
            return self._state()

    def unlock(
        self, ident: object, epoch: object, terminal_seq: object, dismissed: object = 0
    ) -> dict[str, Any]:
        """The user typed the code in the terminal. Refused (``why``) when the console is locked or
        changed since the code was shown, when a terminal-class or unknown tool was used since, or
        a terminal-class one has not finished, or while calls are unfinished that the user did not
        say ``yes`` to (``dismissed``: ``running_upto`` as it was when the user was asked)."""
        upto = dismissed if isinstance(dismissed, int) else 0
        with self._mutex:
            console = self._mine(ident)
            if console is None:
                return self._gone(ident)
            why = self._stale(epoch) or self._terminal_used(terminal_seq)
            if why is None and self._unfinished_after(upto):
                why = "browser-calls"
            if why is not None:
                return {"ok": False, "why": why, **self._state()}
            agreed = [
                run
                for run, call in self._running.items()
                if call.kind != KIND_TERMINAL and call.number <= upto
            ]
            record = {"event": "console", "action": "unlock", "dismissed": len(agreed)}
            if not self._log(record):
                return {"ok": False, "why": "not-logged", **self._state()}
            for run in agreed:
                del self._running[run]
            self._running_lost = 0
            self._unknown.clear()
            console.unlocked, console.relocked = True, None
            self._turn += 1
            return {"ok": True, **self._state()}

    def check(self, ident: object, epoch: object, terminal_seq: object = None) -> dict[str, Any]:
        """May a write prepared under ``epoch`` go on right now? (Asked when the request arrives,
        and again just before the file is replaced.)"""
        with self._mutex:
            console = self._mine(ident)
            if console is None:
                return self._gone(ident)
            why = self._stale(epoch)
            if why is None and not console.unlocked:
                why = "not-unlocked"
            if why is None and terminal_seq is not None:
                why = self._terminal_used(terminal_seq)
            return {"ok": why is None, "why": why, **self._state()}

    def _stale(self, epoch: object) -> str | None:
        console = self._console
        assert console is not None
        if console.locked is not None:
            return "locked"
        return None if epoch == self.epoch else "changed"

    def _terminal_used(self, seen: object) -> str | None:
        self._sweep()
        running = any(call.kind == KIND_TERMINAL for call in self._running.values())
        return "terminal-used" if running or seen != self._terminal_seq else None

    def _unfinished_after(self, upto: int) -> bool:
        return self._running_lost > upto or any(
            call.kind != KIND_TERMINAL and call.number > upto for call in self._running.values()
        )

    # -- what the hooks report ---------------------------------------------------------------

    def saw(
        self,
        event: str,
        payload: Mapping[str, Any],
        tools: Tools = Tools(),  # noqa: B008 - frozen
    ) -> None:
        """Called for every hook event BEFORE it is answered, and for one that the hook client could
        read but not hand over (without its input)."""
        with self._mutex:
            if event in (protocol.EVENT_PRE, protocol.EVENT_APPROVAL):
                self._saw_tool(event, payload, tools)
            elif event == protocol.EVENT_POST:
                self._saw_result(payload, tools)
            elif event in (protocol.EVENT_PROMPT, protocol.EVENT_SESSION):
                self._saw_turn(payload)

    def unread(self, event: str, payload: Mapping[str, Any]) -> None:
        """A tool call went by that a hook, or this process, could not read (spec §11, revision 71).
        It may be the click, so it locks like one, whatever tool the text says it is; nothing in
        ``payload`` can be relied on."""
        with self._mutex:
            said = _text(payload.get("tool_name"))
            tool = f"{said} (not readable)" if said else "a call that was not readable"
            session = _text(payload.get("session_id"))
            noted = self._note_running(
                event, {"session_id": session, "cwd": payload.get("cwd")}, KIND_BROWSER, tool
            )
            if noted:
                self._note_browser(_UNREAD)
            why = "a tool call was made that boundkeep could not read"
            self._lock(f"{why}; its text says {said}" if said else why, tool, session)

    def _saw_tool(self, event: str, payload: Mapping[str, Any], tools: Tools) -> None:
        name = payload.get("tool_name")
        if not isinstance(name, str) or not name:
            self.unread(event, payload)
            return
        kind = tool_kind(name, tools)
        if kind is None:
            return
        noted = self._note_running(event, payload, kind, _text(name))
        if noted and kind == KIND_BROWSER:
            self._note_browser(_text(name))
        self._react(kind, name, _text(payload.get("session_id")), tools)

    def _react(self, kind: str, name: str, session: str, tools: Tools) -> None:
        """A tool of ``kind`` is about to run, or has just run: what that does to the console."""
        tool = _text(name)
        if kind == KIND_BROWSER:
            why = f"a tool that can act in a browser or on the desktop was used ({tool})"
            self._lock(why, tool, session)
            return
        self._terminal_seq += 1  # a code that is being typed is void, vouched for or not
        if tools.vouched(name):
            return
        what = "that can use a terminal" if kind == KIND_TERMINAL else "boundkeep does not know"
        self._step_back(f"an MCP tool {what} was used ({tool})", tool, session)

    def _note_browser(self, tool: str) -> None:
        count, _at = self._browser_used.get(tool, (0, ""))
        if count or len(self._browser_used) < _MAX_RUNNING:
            self._browser_used[tool] = (count + 1, self._now())

    @staticmethod
    def _run_name(payload: Mapping[str, Any]) -> str | None:
        """A call's name in ``_running``: its id within its session; None without an id."""
        use = payload.get("tool_use_id")
        if not isinstance(use, str) or not use:
            return None
        return f"{_text(payload.get('session_id'))}\n{use[:_SHOWN]}"

    def _note_running(self, event: str, payload: Mapping[str, Any], kind: str, tool: str) -> bool:
        """Remember a call as unfinished; False when it was known already. Normally at its
        PreToolUse; a PermissionRequest (it has no ``tool_use_id``) adds one only when no call of
        the same session, tool and input is known, which means that its PreToolUse never got here
        (revision 71, MC-6)."""
        session = _text(payload.get("session_id"))
        digest = input_hash(payload["tool_input"]) if "tool_input" in payload else None
        run = self._run_name(payload) if event == protocol.EVENT_PRE else None
        known = run is not None and run in self._running
        if run is None:
            run = f"?{secrets.token_hex(8)}"
            if event != protocol.EVENT_PRE and any(
                (call.session, call.tool) == (session, tool)
                and (digest is None or call.digest in (None, digest))
                for call in self._running.values()
            ):
                return False
        self._running_seen += 1
        self._running[run] = Running(
            self._running_seen,
            kind,
            tool,
            session,
            _text(payload.get("cwd")),
            self._clock(),
            self._now(),
            digest,
        )
        while len(self._running) > _MAX_RUNNING:
            # a terminal call counts for minutes only and leaves no number behind: not that one
            oldest = [r for r, call in self._running.items() if call.kind != KIND_TERMINAL][:1]
            dropped = self._running.pop(oldest[0] if oldest else next(iter(self._running)))
            if dropped.kind != KIND_TERMINAL:
                self._running_lost = max(self._running_lost, dropped.number)
        return not known

    def _saw_result(self, payload: Mapping[str, Any], tools: Tools) -> None:
        run = self._run_name(payload)
        known = run is not None and (
            self._running.pop(run, None) is not None or run in self._finished
        )
        known = self._finish_unnamed(payload) or known
        if run is not None and run not in self._finished:
            self._finished.append(run)  # a second install's hook reports it once more
        name = payload.get("tool_name")
        kind = None if known else tool_kind(name, tools)
        if kind is not None and isinstance(name, str):
            # It ran, and its start was never seen, or the user had said it was over
            if kind == KIND_BROWSER:
                self._note_browser(_text(name))
            self._react(kind, name, _text(payload.get("session_id")), tools)
        use = payload.get("tool_use_id")
        if not isinstance(use, str) or not use:
            return
        for key, ask in list(self._asks.items()):
            if ask.tool_use_id == use:
                self._drop_ask(key)
        for ident, item in list(self._items.items()):
            if item.ask.tool_use_id == use:  # a host that does not stop the hook (threat model §7)
                self._end(ident, "elsewhere")
        for entry in self._history:
            if entry["tool_use_id"] == use and entry["result"] == "allow":
                entry["ran"] = True

    def _finish_unnamed(self, payload: Mapping[str, Any]) -> bool:
        """The result of a call that was noted without its id: the oldest one of the same session,
        tool and input is over. Not one of another input: that may still wait in its dialog."""
        same = (_text(payload.get("session_id")), _text(payload.get("tool_name")))
        waiting = [
            run
            for run, call in self._running.items()
            if run.startswith("?") and (call.session, call.tool) == same and call.digest
        ]
        digest = input_hash(payload.get("tool_input")) if waiting else None
        for run in waiting:
            if self._running[run].digest == digest:
                del self._running[run]
                return True
        return False

    def _saw_turn(self, payload: Mapping[str, Any]) -> None:
        """A new prompt (or a resumed session): the main agent's earlier questions are over. Those
        of sub-agents, which can run in the background, are not."""
        session = payload.get("session_id")
        for key in [k for k in self._asks if k[0] == session and not k[2]]:
            self._drop_ask(key)
        for ident, item in list(self._items.items()):
            if item.ask.key[0] == session and not item.ask.key[2]:
                self._end(ident, "elsewhere")

    def denied(self, payload: Mapping[str, Any]) -> None:
        """The call was denied here: it never runs, so it is not unfinished either, and it left
        nothing in a browser."""
        run = self._run_name(payload)
        with self._mutex:
            call = self._running.pop(run, None) if run is not None else None
            if call is not None and call.kind == KIND_BROWSER:
                count, at = self._browser_used.pop(call.tool, (1, ""))
                if count > 1:
                    self._browser_used[call.tool] = (count - 1, at)

    def _drop_ask(self, key: tuple[str, ...]) -> None:
        self._asks.pop(key, None)
        self._matched.discard(key)

    # -- questions ---------------------------------------------------------------------------

    @property
    def accepting(self) -> bool:
        """An unlocked console is open (asks are remembered only then)."""
        with self._mutex:
            self._expire()
            return self._accepting()

    def not_asked(self, payload: Mapping[str, Any]) -> None:
        """The call was answered without a question: an earlier question about the same call is
        over, so that a dialog boundkeep did not cause (the user's own ask rule) is not taken for
        it."""
        if not self.accepting:
            return
        key = call_key(payload)
        if key is not None:
            with self._mutex:
                self._drop_ask(key)

    def note_ask(self, payload: Mapping[str, Any], decision: Decision) -> None:
        """Remember an ``ask`` that is about to be answered, for the PermissionRequest hook that
        Claude Code starts with the dialog."""
        if not self.accepting:
            return
        key = call_key(payload)
        if key is None:
            return
        tool = _text(payload.get("tool_name"))
        block = page_block(payload, decision)
        view = _item_view(payload, decision) if block is None else {}
        if block is None and len(json.dumps(view, ensure_ascii=True)) > MAX_ITEM_BYTES:
            block = "too-long"
        with self._mutex:
            console = self._console
            if console is None or not self._accepting():
                return
            self._drop_ask(key)
            if block is not None:
                self._terminal_only(console, tool, block)
                return
            use = payload.get("tool_use_id")
            self._asks[key] = Ask(
                key, use if isinstance(use, str) else "", key[-1], view, self._clock()
            )
            while len(self._asks) > _MAX_ASKS:
                self._drop_ask(next(iter(self._asks)))

    def _terminal_only(self, console: _Console, tool: str, block: str) -> None:
        console.terminal_only.append({"tool": tool, "why": BLOCK_TEXT[block], "at": self._now()})

    def register(self, ident: object, event: Mapping[str, Any]) -> str:
        """A PermissionRequest hook started. ``ask``: wait and poll; ``none``: exit, the dialog in
        Claude Code is the only place to answer."""
        if not isinstance(ident, str) or _ID.fullmatch(ident) is None:
            return protocol.DECISION_NONE
        key = call_key(event)
        with self._mutex:
            self._expire()
            self._sweep()
            console = self._console
            if key is None or ident in self._items or console is None or not self._accepting():
                return protocol.DECISION_NONE
            now = self._clock()
            if console.page_at is None or now - console.page_at > PAGE_SILENT_S:
                return protocol.DECISION_NONE
            ask = self._asks.get(key)
            if ask is None:
                return protocol.DECISION_NONE  # not a question of ours (the user's own ask rule)
            tool, session = key[4], key[0]
            twins = [i for i, item in self._items.items() if item.ask.key == key]
            if any(self._items[twin].ask is ask for twin in twins):
                return protocol.DECISION_NONE  # the same dialog, through a second install's hook
            if twins:
                for twin in twins:
                    self._end(twin, "ambiguous")
                self._drop_ask(key)
                self._terminal_only(console, tool, "ambiguous")
                return protocol.DECISION_NONE
            if key in self._matched:
                return protocol.DECISION_NONE
            block = self._no_room(session, now)
            if block is not None:
                self._terminal_only(console, tool, block)
                return protocol.DECISION_NONE
            self._matched.add(key)
            self._items[ident] = Item(secrets.token_hex(8), ask, now, self._now(), now)
            return protocol.DECISION_ASK

    def _no_room(self, session: str, now: float) -> str | None:
        mine = sum(item.ask.key[0] == session for item in self._items.values())
        if len(self._items) >= MAX_WAITING or mine >= MAX_WAITING_PER_SESSION:
            return "queue-full"
        _count, until = self._refused.get(session, (0, 0.0))
        return "refused" if until and now < until else None

    def poll(self, ident: object, done: object = None) -> str:
        """The hook process ``ident`` asks again: ``ask`` (still waiting), the user's ``allow`` or
        ``deny`` (handed out once), or ``none``. ``done``: it gives up waiting."""
        with self._mutex:
            self._expire()
            item = self._items.get(ident) if isinstance(ident, str) else None
            if item is None or not isinstance(ident, str):
                return protocol.DECISION_NONE
            now = self._clock()
            if now - item.last_poll > HOOK_SILENT_S:
                self._end(ident, "elsewhere")
                return protocol.DECISION_NONE
            if done is not None:
                self._end(ident, "timeout")
                return protocol.DECISION_NONE
            if not self._accepting():  # every lock ends the items; this is the second look
                self._end(ident, "locked")
                return protocol.DECISION_NONE
            item.last_poll = now
            if item.verdict is None:
                return protocol.DECISION_ASK
            verdict = item.verdict
            self._end(ident, verdict)
            return verdict

    def _end(self, ident: str, result: str) -> None:
        """The question is over: ``allow`` / ``deny`` (handed to the hook), ``elsewhere``,
        ``timeout``, ``locked``, ``closed`` or ``ambiguous``."""
        item = self._items.pop(ident)
        waited = round(self._clock() - item.since, 1)
        record = self._record(item, "result", result)
        record["waited_s"] = waited
        if item.verdict is not None and result not in ("allow", "deny"):
            record["answered"] = item.verdict  # decided on the page, but the hook was gone
        self._log(record)
        self._history.append(
            {
                "ref": item.ref,
                "tool": item.ask.key[4],
                "session": item.ask.key[0],
                "tool_use_id": item.ask.tool_use_id,
                "result": result,
                "at": self._now(),
                "waited_s": waited,
                "ran": False,
                "ended": self._clock(),
            }
        )
        session = item.ask.key[0]
        if result == "allow":
            self._refused.pop(session, None)
        elif result == "deny":
            count = self._refused.get(session, (0, 0.0))[0] + 1
            if count >= REFUSALS_IN_A_ROW:
                self._refused[session] = (0, self._clock() + REFUSED_PAUSE_S)
            else:
                self._refused[session] = (count, 0.0)
            while len(self._refused) > _MAX_RUNNING:
                del self._refused[next(iter(self._refused))]

    def _record(self, item: Item, action: str, result: str) -> dict[str, Any]:
        return {
            "event": "approval",
            "action": action,
            "result": result,
            "approval_id": item.ref,
            "session_id": item.ask.key[0],
            "tool_name": item.ask.key[4],
            "tool_use_id": item.ask.tool_use_id,
            "input_sha256": item.ask.sha256,
        }

    # -- the page ----------------------------------------------------------------------------

    def pending(self, ident: object) -> dict[str, Any]:
        """The questions, oldest first, for the approval page (which counts as open from now)."""
        with self._mutex:
            console = self._mine(ident)
            if console is None:
                return self._gone(ident)
            now = self._clock()
            console.page_at = now
            state = self._state()
            return {
                **state,
                "items": [
                    {
                        "ref": item.ref,
                        "tool": item.ask.key[4],
                        "session": item.ask.key[0],
                        "at": item.at,
                        "age_s": round(now - item.since, 1),
                        "answered": item.verdict,
                    }
                    for item in self._items.values()
                ],
                "terminal_only": list(console.terminal_only),
                "recent": [
                    {
                        **{k: v for k, v in entry.items() if k not in ("tool_use_id", "ended")},
                        "age_s": round(now - entry["ended"], 1),
                    }
                    for entry in reversed(self._history)
                ],
            }

    def item(self, ident: object, ref: object) -> dict[str, Any]:
        """One question in full. The first time also starts the second before it may be answered."""
        with self._mutex:
            if self._mine(ident) is None:
                return self._gone(ident)
            found = self._find(ref)
            if found is None:
                return {"item": None}
            _ident, item = found
            if item.shown_at is None:
                item.shown_at = self._clock()
            return {"item": {"ref": item.ref, "at": item.at, **item.ask.view}}

    def _find(self, ref: object) -> tuple[str, Item] | None:
        self._sweep()
        return next(((i, item) for i, item in self._items.items() if item.ref == ref), None)

    def decide(self, ident: object, epoch: object, ref: object, verdict: object) -> dict[str, Any]:
        """The user's answer on the page. It is logged before it counts; the waiting hook fetches
        it with its next poll."""
        with self._mutex:
            console = self._mine(ident)
            if console is None:
                return self._gone(ident)
            why = self._stale(epoch)
            if why is None and not console.unlocked:
                why = "not-unlocked"
            found = self._find(ref) if why is None else None
            if why is None and found is None:
                why = "no-longer-waiting"
            if why is None and verdict not in (protocol.DECISION_ALLOW, protocol.DECISION_DENY):
                why = "unknown-answer"
            if why is not None or found is None:
                return {"ok": False, "why": why, "locked": console.locked}
            item = found[1]
            if item.verdict is not None:
                return {"ok": False, "why": "already-answered"}
            if item.shown_at is None or self._clock() - item.shown_at < MIN_SHOWN_S:
                return {"ok": False, "why": "too-soon"}
            if not self._log(self._record(item, "decide", str(verdict))):
                return {"ok": False, "why": "not-logged"}
            item.verdict = str(verdict)
            return {"ok": True}


def _item_view(payload: Mapping[str, Any], decision: Decision) -> dict[str, Any]:
    """What the page shows of a question. ``input`` is whole (a long one is not shown at all); the
    rest says who wrote what: ``why`` is the rules', the model's or boundkeep's."""
    if decision.llm is not None and decision.llm.get("outcome") != "not-sent":
        author = "model"
    elif decision.decided_by.startswith("rule"):
        author = "rule"
    else:
        author = "boundkeep"
    gray = author == "boundkeep" and decision.verdict == "gray"
    why = GRAY_WHY if gray else decision.reason
    llm = decision.llm or {}
    risk = llm.get("risk")
    return {
        "tool": _text(payload.get("tool_name")),
        "input": payload.get("tool_input"),
        "cwd": _text(payload.get("cwd"), 4096),
        "project_dir": _text(payload.get("project_dir"), 4096),
        "session": _text(payload.get("session_id")),
        "agent": _text(payload.get("agent_id")),
        "agent_type": _text(payload.get("agent_type")),
        "author": author,
        "why": why,
        "hint": decision.hint,  # the content scan's; the path in it is the agent's words
        "decided_by": decision.decided_by,
        "rules": list(decision.rule_ids),
        "gray_reasons": list(decision.gray_reasons),
        "programs": list(decision.programs),
        "risk_tags": list(decision.risk_tags),
        "risk": risk if isinstance(risk, (int, str)) else None,
        "tainted": bool(decision.taint and decision.taint.get("tainted")),
        "intents": [text[:_SHOWN] for text in decision.intents[-3:]],
    }
