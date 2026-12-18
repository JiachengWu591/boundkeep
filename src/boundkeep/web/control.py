"""What ``boundkeep web --control`` may do, and who may ask for it (spec §11 "Web 控制台的写操作",
revision 70; docs/web-threat-model.md).

Three credentials, each adding to the one before:

* the session cookie (:class:`boundkeep.web.security.Gate`): reads the audit log, as in M5;
* the page token: given to the page that logged in, in the fragment of the redirect; reads the
  questions and may ask for a code. It is sent in a request header, so it is the CSRF token too;
* the write token: given to that page once, after the user typed the code into the terminal;
  answers questions and prepares policy writes.

The daemon holds the lock and the questions. Every write asks it on the spot, with the ``epoch``
of the unlock, and what it cannot be asked about is not done. Once this console is locked by a
browser-class tool, or unknown to the daemon, it stays so: start ``boundkeep web --control`` again.
"""

from __future__ import annotations

import contextlib
import hmac
import secrets
import threading
from collections.abc import Callable, Iterator, Sequence
from typing import Any, Final

from boundkeep.apptext import Say
from boundkeep.cli import printable
from boundkeep.web.confirm import Confirmation, Confirmations, NeedsYes, Refused, Unreachable
from boundkeep.web.link import DaemonLink, LinkError

__all__ = ["BEAT_S", "WHY", "Control", "describe_calls"]

BEAT_S: Final = 2.0
WHY: Final[dict[str, str]] = {
    "locked": "the console is locked",
    "changed": "the console was locked or unlocked since; unlock it again",
    "not-unlocked": "the console is not unlocked",
    "terminal-used": "an agent used a terminal tool, or an MCP tool that boundkeep does not know, "
    "meanwhile; ask for a new code",
    "no-longer-waiting": "this question is no longer waiting (answered in Claude Code, or over)",
    "already-answered": "this question was answered already",
    "unknown-answer": "the answer must be allow or deny",
    "too-soon": "the question has not been on the page for a second yet",
    "not-logged": "the audit log could not be written, so nothing was done",
}
GONE: Final = (
    "the daemon no longer knows this console (it was restarted, or another console was started)"
)
# The daemon's ``why`` of a console that is over (spec §11, revision 75); GONE when an older daemon
# gives none.
GONE_WHY: Final[dict[str, str]] = {
    "replaced": "another console was started, so this one is over",
    "silent": "the daemon had not heard from this console for ten seconds, so it is over",
    "closed": "this console was closed",
    "unknown": "the daemon does not know this console: it was restarted",
}


_ENGLISH: Final = Say("en")


def describe_calls(state: dict[str, Any], say: Say = _ENGLISH) -> list[str]:
    """The terminal's lines about calls that lock and have not been seen to finish."""
    lines = [say("calls-head")]
    for call in state.get("running", []):
        shown = {
            "at": printable(str(call.get("at")), 40),
            "tool": printable(str(call.get("tool")), 100),
            "session": printable(str(call.get("session")), 60),
        }
        if call.get("cwd"):
            lines.append(say("calls-one-in", cwd=printable(str(call.get("cwd")), 120), **shown))
        else:
            lines.append(say("calls-one", **shown))
    more = state.get("running_more")
    if more:
        lines.append(say("calls-more", count=more))
    if state.get("running_lost"):
        lines.append(say("calls-lost"))
    lines.append(say("calls-foot"))
    return lines


def describe_browser(
    state: dict[str, Any], say: Say = _ENGLISH, *, new_window: bool = False
) -> list[str]:
    """The terminal's lines, at the start, about browser-class tools used before: what one of them
    left in the browser itself (a script for every new page) presses buttons on this console too,
    whatever its port (spec §11 "锁", revision 71). ``new_window``: the page opens in a browser
    started for it, which such a script does not reach (measured, revision 75); what is left is a
    program that still works the mouse."""
    tools = [printable(str(tool), 120) for tool in state.get("browser_used", [])]
    if not tools:
        return []
    last = printable(str(state.get("browser_used_at")), 40)
    return [
        say("browser-used", last=last, tools=", ".join(tools)),
        say("browser-used-window" if new_window else "browser-used-link"),
    ]


def running_for(state: dict[str, Any], say: Say = _ENGLISH) -> str:
    """How far back the daemon remembers."""
    minutes = int(float(state.get("uptime_s") or 0) // 60)
    if minutes < 60:
        return say("running-for-min", minutes=minutes)
    return say("running-for-hours", hours=minutes // 60, minutes=minutes % 60)


def describe_unknown(state: dict[str, Any], say: Say = _ENGLISH) -> list[str]:
    """The terminal's lines about MCP tools nobody vouched for, before a code is typed: one that
    can work a page may have left something in this one, and the same page will be unlocked (spec
    §11 "锁", revision 71)."""
    tools = [printable(str(tool), 100) for tool in state.get("unknown_tools", [])]
    if not tools:
        return []
    more, named = state.get("unknown_more"), ", ".join(tools)
    return [
        say("unknown-used-more", tools=named, more=more)
        if more
        else say("unknown-used", tools=named),
        say("unknown-advice"),
    ]


def _turn(epoch: object) -> int:
    """The counting part of an epoch (``<daemon run>.<number>``); -1 for none."""
    number = epoch.rpartition(".")[2] if isinstance(epoch, str) else ""
    return int(number) if number.isdigit() else -1


def _same(offered: str | None, expected: str | None) -> bool:
    if not offered or not expected:
        return False
    return hmac.compare_digest(offered.encode("utf-8", "replace"), expected.encode("ascii"))


class Control:
    def __init__(self, link: DaemonLink, out: Callable[[str], None], say: Say = _ENGLISH) -> None:
        self.link = link
        self.out = out
        self.say = say  # the language of the terminal
        self.confirmations = Confirmations(out, say)
        self.page_token = secrets.token_urlsafe(32)
        self.dismissed = 0  # the last browser call the user said yes to at the start
        self.browser_driven = False  # by an agent, since the daemon was started
        self._mutex = threading.Lock()  # never held while calling anything else
        self._write_token: str | None = None
        self._epoch: str | None = None
        self._dead: str | None = None
        self.over: str | None = None  # why the daemon does not know it any more (``GONE_WHY``)
        self.ended = threading.Event()  # set with ``over``
        self.tell_over = True  # ``boundkeep app`` says it in its own words
        self._told = 0  # the last lock by an unknown tool that was reported (its epoch's number)
        self._unreachable: str | None = None
        self._pages = 0
        self.closing = threading.Event()  # the server stops: the streams end by themselves

    # -- the pages ---------------------------------------------------------------------------

    @property
    def pages(self) -> int:
        """How many requests that stay open as long as their page does are open right now."""
        with self._mutex:
            return self._pages

    @contextlib.contextmanager
    def page_here(self) -> Iterator[None]:
        """Around such a request (``boundkeep app`` ends when there has been none for a while)."""
        with self._mutex:
            self._pages += 1
        try:
            yield
        finally:
            with self._mutex:
                self._pages -= 1

    # -- credentials -------------------------------------------------------------------------

    def page_ok(self, offered: str | None) -> bool:
        return _same(offered, self.page_token)

    def write_ok(self, offered: str | None) -> bool:
        with self._mutex:
            return self._dead is None and _same(offered, self._write_token)

    @property
    def dead(self) -> str | None:
        """Why this console can do nothing any more, or None."""
        with self._mutex:
            return self._dead

    def _die(self, why: str) -> None:
        with self._mutex:
            if self._dead is not None:
                return
            self._dead = why
            self._write_token = self._epoch = None
        self.confirmations.void(why)
        self.out(self.say("locked-for-good", why=self.say.phrase(printable(why, 300))))

    def _finish(self, answer: dict[str, Any]) -> str:
        """The daemon does not know this console any more: nothing brings it back. Returns the
        text; said once, also when the console was locked before."""
        said = answer.get("why")
        why = GONE_WHY.get(said, GONE) if isinstance(said, str) else GONE
        with self._mutex:
            if self.over is not None:
                return self._dead or why
            self.over = said if isinstance(said, str) and said in GONE_WHY else "unknown"
            self._dead = why
            self._write_token = self._epoch = None
        self.confirmations.void(why)
        if self.tell_over:
            self.out(self.say("over", why=self.say.phrase(why)))
        self.ended.set()
        return why

    def _forget(self) -> None:
        with self._mutex:
            self._write_token = self._epoch = None

    # -- the daemon --------------------------------------------------------------------------

    def _ask(self, op: str, **fields: Any) -> dict[str, Any]:
        """One question to the daemon; notices that this console is over. Raises ``Refused``."""
        dead = self.dead
        if dead is not None:
            raise Refused(dead)
        try:
            answer = self.link.call(op, **fields)
        except LinkError as exc:
            with self._mutex:
                self._unreachable = str(exc)
            raise Unreachable(str(exc)) from None
        with self._mutex:
            self._unreachable = None
        if answer.get("gone"):
            raise Refused(self._finish(answer))
        locked = answer.get("locked")
        if isinstance(locked, str):
            self._die(locked)
            raise Refused(locked)
        if answer.get("unlocked") is False and _turn(answer.get("epoch")) > _turn(self._epoch):
            self._forget()
        self._note_relocked(answer.get("relocked"))
        return answer

    def _note_relocked(self, relocked: object) -> None:
        """Say once in the terminal that an unknown MCP tool put the lock back on."""
        if not isinstance(relocked, dict):
            return
        turn, why = relocked.get("turn"), str(relocked.get("why"))
        with self._mutex:
            if not isinstance(turn, int) or turn <= self._told:
                return
            self._told = turn
        self.confirmations.void(why)
        self.out(self.say("locked-again", why=self.say.phrase(printable(why, 300))))

    def beat(self) -> None:
        """Tell the daemon this process is alive, and hear whether the console is locked. A locked
        one goes on asking, only to hear that another one took its place (revision 75)."""
        if self.dead is not None:
            if self.over is None:
                with contextlib.suppress(LinkError):
                    answer = self.link.call("state")
                    if answer.get("gone"):
                        self._finish(answer)
            return
        try:
            self._ask("state")
        except Refused:
            return  # noticed above; the next beat tries again unless the console is over

    def snapshot(self) -> dict[str, Any]:
        """Everything the approval page shows but the questions' content. Asking for it is how
        the page counts as open."""
        try:
            answer = self._ask("pending")
        except Refused as exc:
            return {"ok": False, "dead": self.dead, "why": str(exc)}
        keep = ("unlocked", "relocked", "items", "recent", "terminal_only", "waiting")
        return {"ok": True, "dead": None, **{k: answer[k] for k in keep if k in answer}}

    def item(self, ref: str) -> dict[str, Any] | None:
        found = self._ask("item", ref=ref).get("item")
        return found if isinstance(found, dict) else None

    def decide(self, ref: str, verdict: str) -> None:
        """Answer a question. Raises ``Refused`` with the reason when it did not count."""
        with self._mutex:
            epoch = self._epoch
        answer = self._ask("decide", epoch=epoch, ref=ref, answer=verdict)
        if not answer.get("ok"):
            why = str(answer.get("why"))
            raise Refused(WHY.get(why, why))

    def relock(self) -> None:
        self._ask("relock")
        self._forget()
        self.confirmations.void("the console was locked from the page")
        self.out(self.say("locked-from-page"))

    def check(self, *, epoch: str | None = None, terminal_seq: int | None = None) -> dict[str, Any]:
        """The daemon's word, now, that a write may go on. Raises ``Refused``."""
        if epoch is None:
            with self._mutex:
                epoch = self._epoch
        answer = self._ask("check", epoch=epoch, terminal_seq=terminal_seq)
        if not answer.get("ok"):
            why = str(answer.get("why"))
            raise Refused(WHY.get(why, why))
        return answer

    # -- codes -------------------------------------------------------------------------------

    def ask_unlock(self) -> tuple[Confirmation, float]:
        state = self._ask("state")
        epoch, seq = state["epoch"], state["terminal_seq"]
        if state.get("terminal_running"):
            raise Refused("an agent's call of a terminal tool has not finished")
        return self.confirmations.ask(
            [
                "",
                self.say("unlock-asked"),
                *describe_unknown(state, self.say),
            ],
            lambda upto: self._unlock(epoch, seq, upto),
        )

    def _unlock(self, epoch: str, seq: int, upto: int | None) -> dict[str, Any]:
        dismissed = max(self.dismissed, upto or 0)
        answer = self._ask("unlock", epoch=epoch, terminal_seq=seq, dismissed=dismissed)
        if not answer.get("ok"):
            why = str(answer.get("why"))
            if why == "browser-calls":
                raise NeedsYes(describe_calls(answer, self.say), answer["running_upto"])
            raise Refused(WHY.get(why, why))
        token = secrets.token_urlsafe(32)
        with self._mutex:
            self._write_token, self._epoch = token, str(answer["epoch"])
        self.out(self.say("unlock-done"))
        return {"write_token": token}

    def ask_write(
        self, lines: Sequence[str], write: Callable[[Callable[[], None]], dict[str, Any]]
    ) -> tuple[Confirmation, float]:
        """A code for one policy write. ``write`` gets a function that raises ``Refused`` unless
        the daemon still agrees; it must call that right before it replaces the file."""
        state = self.check()
        seq = state["terminal_seq"]
        with self._mutex:
            epoch = self._epoch
        if state.get("terminal_running"):
            raise Refused("an agent's call of a terminal tool has not finished")

        def allowed() -> None:
            self.check(epoch=epoch, terminal_seq=seq)

        def act(_token: object) -> dict[str, Any]:
            allowed()
            return write(allowed)

        return self.confirmations.ask(lines, act)
