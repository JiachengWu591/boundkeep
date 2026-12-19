"""Codes typed into the terminal (spec §11 "码", revision 70; docs/web-threat-model.md 4.2, 4.4).

The page shows an 8-digit code; the user types it into the terminal that runs ``boundkeep web
--control``. That is what the browser side cannot do by itself, whoever drives it. One code at a
time, good for two minutes and for exactly one thing: the action it was made for, under the state
of the daemon's lock it was made under. Three wrong lines void it.

``typed`` runs on the terminal's reader thread, everything else on the web server's threads.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from boundkeep.apptext import Say
from boundkeep.cli import printable

__all__ = ["Confirmation", "Confirmations", "NeedsYes", "Refused", "Unreachable"]

CODE_DIGITS: Final = 8
CODE_S: Final = 120.0
MAX_WRONG: Final = 3
_KEPT: Final = 8  # finished ones whose outcome a page may still ask for


class Refused(Exception):
    """The confirmed action was not done (the message is for the user)."""


class Unreachable(Refused):
    """The daemon did not answer: what was asked may or may not have been done."""


class NeedsYes(Exception):
    """The code was right, but the user must also type ``yes`` to what ``lines`` say."""

    def __init__(self, lines: Sequence[str], token: Any) -> None:
        super().__init__("needs yes")
        self.lines = list(lines)
        self.token = token  # handed back to the action with the yes


@dataclass
class Confirmation:
    ident: str
    code: str
    act: Callable[[Any], dict[str, Any]]  # gets None, or the ``NeedsYes`` token after a yes
    expires: float
    wrong: int = 0
    state: str = "waiting"  # waiting | done | failed | void
    detail: str = ""
    result: dict[str, Any] = field(default_factory=dict)
    ask: NeedsYes | None = None


class Confirmations:
    def __init__(
        self,
        out: Callable[[str], None],
        say: Say | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``say``: the language of the terminal. What the page is told (``detail``) stays in
        English; the page translates it itself."""
        self._out = out
        self._say = say or Say("en")
        self._clock = clock
        self._mutex = threading.RLock()
        self._active: Confirmation | None = None
        self._all: dict[str, Confirmation] = {}

    def ask(
        self, lines: Sequence[str], act: Callable[[Any], dict[str, Any]]
    ) -> tuple[Confirmation, float]:
        """A new code for ``act``, announced in the terminal by ``lines``; an earlier code that
        was not typed yet is void. Returns it and the seconds it is good for."""
        with self._mutex:
            self._void("another code was asked for", quiet=True)
            code = "".join(secrets.choice("0123456789") for _ in range(CODE_DIGITS))
            made = Confirmation(secrets.token_hex(16), code, act, self._clock() + CODE_S)
            self._active = made
            self._all[made.ident] = made
            while len(self._all) > _KEPT:
                del self._all[next(iter(self._all))]
            for line in lines:
                self._out(line)
            self._out(self._say("code-ask", digits=CODE_DIGITS, minutes=f"{CODE_S / 60:g}"))
            return made, CODE_S

    def void(self, why: str) -> None:
        with self._mutex:
            self._void(why)

    def _void(self, why: str, *, quiet: bool = False) -> None:
        active = self._active
        if active is None:
            return
        self._active = None
        active.state, active.detail = "void", why
        if not quiet:
            # the reason can name a tool (review MH-10)
            self._out(self._say("code-void", why=self._say.phrase(printable(why, 300))))

    def _expire(self) -> None:
        if self._active is not None and self._clock() > self._active.expires:
            self._void("it was not typed in time")

    def status(self, ident: str) -> dict[str, Any] | None:
        """How a confirmation stands. The result is handed out once: it may carry a token."""
        with self._mutex:
            self._expire()
            found = self._all.get(ident)
            if found is None:
                return None
            answer: dict[str, Any] = {"state": found.state, "detail": found.detail}
            if found.state == "done":
                answer["result"], found.result = found.result, {}
            elif found.state == "waiting":
                answer["needs_yes"] = found.ask is not None
                answer["left_s"] = round(max(0.0, found.expires - self._clock()), 0)
            return answer

    def typed(self, line: str) -> None:
        """One line from the terminal."""
        text = line.strip()
        if not text:
            return
        with self._mutex:
            self._expire()
            active = self._active
            if active is None:
                self._out(self._say("code-none"))
                return
            token = None
            if active.ask is not None:
                if text.lower() != "yes":
                    self._void("the question was not answered with yes")
                    return
                token = active.ask.token
            elif not self._right(active, text):
                return
            try:
                result = active.act(token)
            except NeedsYes as question:
                if active.ask is not None:  # one yes is all an action may ask for
                    self._void("the answer changed meanwhile")
                    return
                active.ask = question
                active.expires = self._clock() + CODE_S
                for text_line in question.lines:
                    self._out(text_line)
                self._out(self._say("code-yes"))
                return
            except Refused as exc:
                self._finish(active, "failed", str(exc))
                self._out(self._say("code-not-done", why=self._say.phrase(str(exc))))
                return
            except Exception as exc:  # noqa: BLE001 - the reader thread must go on
                why = f"internal error ({type(exc).__name__})"
                self._finish(active, "failed", why)
                self._out(self._say("code-not-done", why=self._say.phrase(why)))
                return
            active.result = result
            self._finish(active, "done", "")

    def _right(self, active: Confirmation, text: str) -> bool:
        offered = "".join(ch for ch in text if ch not in " -")
        if hmac.compare_digest(offered.encode("utf-8", "replace"), active.code.encode("ascii")):
            return True
        active.wrong += 1
        left = MAX_WRONG - active.wrong
        if left <= 0:
            self._void("it was typed wrong three times")
        else:
            self._out(self._say("code-wrong-one" if left == 1 else "code-wrong", left=left))
        return False

    def _finish(self, active: Confirmation, state: str, detail: str) -> None:
        active.state, active.detail = state, detail
        self._active = None
