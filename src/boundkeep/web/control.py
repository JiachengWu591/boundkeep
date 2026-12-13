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

import hmac
import secrets
import threading
from collections.abc import Callable, Sequence
from typing import Any, Final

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


def describe_calls(state: dict[str, Any]) -> list[str]:
    """The terminal's lines about calls that lock and have not been seen to finish."""
    lines = [
        "These calls of browser or desktop tools, or of MCP tools boundkeep does not know, have "
        "not been seen to finish (one that failed, or that you refused, is listed too). One of "
        "them may be a click that still waits for your approval in Claude Code:"
    ]
    for call in state.get("running", []):
        where = f" in {printable(str(call.get('cwd')), 120)}" if call.get("cwd") else ""
        lines.append(
            f"  {printable(str(call.get('at')), 40)}  {printable(str(call.get('tool')), 100)}, "
            f"session {printable(str(call.get('session')), 60)}{where}"
        )
    more = state.get("running_more")
    if more:
        lines.append(f"  ... and {more} more")
    if state.get("running_lost"):
        lines.append("  ... and older ones that are not remembered")
    lines.append("Only go on when those sessions are closed, or the calls are over.")
    return lines


def describe_browser(state: dict[str, Any]) -> list[str]:
    """The terminal's lines, at the start, about browser-class tools used before: what one of them
    left in the browser itself (a script for every new page) presses buttons on this console too,
    whatever its port (spec §11 "锁", revision 71)."""
    tools = [printable(str(tool), 120) for tool in state.get("browser_used", [])]
    if not tools:
        return []
    last = printable(str(state.get("browser_used_at")), 40)
    return [
        "Since the daemon was started, agents used tools that can act in a browser or on the "
        f"desktop (last at {last}): {', '.join(tools)}.",
        "What such a tool left in a browser can press the buttons of this console too. Open the "
        "link in a browser that no agent has driven, for example another one than it used.",
    ]


def running_for(state: dict[str, Any]) -> str:
    """How far back the daemon remembers."""
    minutes = int(float(state.get("uptime_s") or 0) // 60)
    span = f"{minutes // 60} h {minutes % 60} min" if minutes >= 60 else f"{minutes} min"
    return f"The daemon has been running for {span}; it knows of no tool used before that."


def describe_unknown(state: dict[str, Any]) -> list[str]:
    """The terminal's lines about MCP tools nobody vouched for, before a code is typed: one that
    can work a page may have left something in this one, and the same page will be unlocked (spec
    §11 "锁", revision 71)."""
    tools = [printable(str(tool), 100) for tool in state.get("unknown_tools", [])]
    if not tools:
        return []
    more = state.get("unknown_more")
    return [
        "Agents used MCP tools that boundkeep does not know or that can use a terminal: "
        + ", ".join(tools)
        + (f" and {more} more" if more else "")
        + ".",
        "If one of them can use your browser or desktop, do not type the code: stop this with "
        "Ctrl+C, start it again, and add the tool to web_console.lock_tools in the policy. If it "
        "cannot, web_console.no_lock_tools keeps it from locking the console.",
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
    def __init__(self, link: DaemonLink, out: Callable[[str], None]) -> None:
        self.link = link
        self.out = out
        self.confirmations = Confirmations(out)
        self.page_token = secrets.token_urlsafe(32)
        self.dismissed = 0  # the last browser call the user said yes to at the start
        self.browser_driven = False  # by an agent, since the daemon was started
        self._mutex = threading.Lock()  # never held while calling anything else
        self._write_token: str | None = None
        self._epoch: str | None = None
        self._dead: str | None = None
        self._told = 0  # the last lock by an unknown tool that was reported (its epoch's number)
        self._unreachable: str | None = None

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
        self.out(f"LOCKED: {printable(why, 300)}.")
        self.out("This console stays locked. Stop it with Ctrl+C and start it again to use it.")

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
            self._die(GONE)
            raise Refused(GONE)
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
        self.out(f"Locked: {printable(why, 300)}. A new code unlocks it again.")

    def beat(self) -> None:
        """Tell the daemon this process is alive, and hear whether the console is locked."""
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
        self.out("Locked from the page. A new code unlocks it again.")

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
                "The approval page in your browser asks to be unlocked. Until it is locked again, "
                "you can answer Claude Code's questions there and change the policy (each change "
                "with a code of its own).",
                *describe_unknown(state),
            ],
            lambda upto: self._unlock(epoch, seq, upto),
        )

    def _unlock(self, epoch: str, seq: int, upto: int | None) -> dict[str, Any]:
        dismissed = max(self.dismissed, upto or 0)
        answer = self._ask("unlock", epoch=epoch, terminal_seq=seq, dismissed=dismissed)
        if not answer.get("ok"):
            why = str(answer.get("why"))
            if why == "browser-calls":
                raise NeedsYes(describe_calls(answer), answer["running_upto"])
            raise Refused(WHY.get(why, why))
        token = secrets.token_urlsafe(32)
        with self._mutex:
            self._write_token, self._epoch = token, str(answer["epoch"])
        self.out(
            "Unlocked. Browser and desktop tools of any session, and MCP tools that the policy "
            "does not vouch for, lock it again."
        )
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
