"""The scan stands still while this computer judges a call (spec §11 "判断时暂停扫描", revision
80): a decision has budgets counted in time, and a scan that keeps the CPU busy can use them up, so
that a denial becomes a question.

``judging`` goes around the part of a decision that is made here and nowhere else around it: not
around waiting for an LLM or for the user. Whatever goes wrong with the pause, the decision neither
fails nor waits for it; what went wrong is kept for the record of the document (``problem``).

The scan always goes on again: when the last of several decisions ends, however it ends, and at the
latest ``MOST_S`` after a decision began. A thread of its own looks after that, so that it does not
depend on a decision that hangs.

``held_s`` says for how long a child has stood still: time that ran out while calls were judged
is not the scanner's failure (revision 81, review S-1).
"""

from __future__ import annotations

import contextlib
import os
import signal
import threading
import time
from collections.abc import Callable, Iterator
from typing import Final, Protocol

MOST_S: Final = 2.0  # what the daemon gives a review: it has answered by then
LOOK_S: Final = 0.25
WAIT_S: Final = 0.05  # for the lock; it is held for microseconds

# What ``stop`` and ``go`` of a target say.
DONE: Final = ""
GONE: Final = "gone"  # the process has ended, which is no fault of the call
FAILED: Final = "failed"
# What a record may say (``not_paused``), with FAILED.
NO_CALL: Final = "no-call"
NOT_RESUMED: Final = "not-resumed"


class Target(Protocol):
    """The process that scans."""

    @property
    def able(self) -> bool: ...  # does this system have such a call at all

    def stop(self) -> str: ...

    def go(self) -> str: ...

    def close(self) -> None: ...


class Group:
    """POSIX: the process group of the child (not tried on Linux yet, spec §16 item 34).

    ``collected`` says that the child has ended and its number is free again: the next process
    that gets it must not be stopped."""

    def __init__(self, group: int, collected: Callable[[], bool] = lambda: False) -> None:
        self._group, self._collected = group, collected
        self.able = hasattr(os, "killpg") and hasattr(signal, "SIGSTOP")

    def _send(self, name: str) -> str:
        if self._collected():
            return GONE
        try:
            os.killpg(self._group, getattr(signal, name))  # type: ignore[attr-defined,unused-ignore]
        except ProcessLookupError:
            return GONE
        except OSError:
            return FAILED
        return DONE

    def stop(self) -> str:
        return self._send("SIGSTOP")

    def go(self) -> str:
        return self._send("SIGCONT")

    def close(self) -> None:
        pass


class _Turn:
    """One decision that is being made."""

    __slots__ = ("over", "until")

    def __init__(self, until: float) -> None:
        self.until = until
        self.over = False


class Pause:
    """Thread-safe. There is one target at most: the scanner never has two children."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        most_s: float = MOST_S,
        look_s: float = LOOK_S,
        wait_s: float = WAIT_S,
    ) -> None:
        self._clock = clock
        self._most_s, self._look_s, self._wait_s = most_s, look_s, wait_s
        self._lock = threading.Lock()
        self._turns: set[_Turn] = set()
        self._target: Target | None = None
        self._end: Callable[[], None] = lambda: None
        self._held = False
        # (the seconds a child has stood still, all of them; since when one does right now)
        self._stood: tuple[float, float | None] = (0.0, None)
        self._problem = ""
        self._watcher: threading.Thread | None = None

    # -- around a decision -------------------------------------------------------------------

    @contextlib.contextmanager
    def judging(self) -> Iterator[None]:
        turn = _Turn(self._clock() + self._most_s)
        self._settle_for(turn)
        try:
            yield
        finally:
            turn.over = True  # the watcher sees it, should the lock not be free now
            self._settle_for(turn)

    def _settle_for(self, turn: _Turn) -> None:
        """Never raises, and waits ``WAIT_S`` at most."""
        try:
            if not self._lock.acquire(timeout=self._wait_s):
                self._problem = FAILED
                return
            try:
                if not turn.over:
                    self._turns.add(turn)
                self._settle()
            finally:
                self._lock.release()
        except Exception:  # noqa: BLE001 - the decision is what matters
            self._problem = FAILED

    def _settle(self) -> bool:
        """Under the lock: stop the target or let it go on, as the decisions of this moment want
        it. False when it should go on and does not."""
        now = self._clock()
        self._turns = {one for one in self._turns if not one.over and one.until > now}
        target, wanted = self._target, bool(self._turns)
        if target is None or wanted == self._held:
            return True
        if not wanted:
            said = self._call(target.go)
            self._hold(said == FAILED)
            return not self._held
        if not target.able:
            self._problem = NO_CALL
            return True
        said = self._call(target.stop)
        self._hold(said == DONE)
        if said == FAILED:
            self._problem = FAILED
            self._call(target.go)  # should a part of it stand still
        return True

    def _hold(self, held: bool) -> None:
        """Under the lock: the target stands still from now on, or no longer does."""
        if held != self._held:
            total, since = self._stood
            now = self._clock()
            if held:
                self._stood = (total, now)
            else:
                self._stood = (total + max(0.0, now - (now if since is None else since)), None)
            self._held = held

    def held_s(self) -> float:
        """For how long a child has stood still for decisions, all in all and up to this moment.
        Only differences of it mean something. Never waits: no lock is taken."""
        total, since = self._stood
        return total if since is None else total + max(0.0, self._clock() - since)

    @staticmethod
    def _call(what: Callable[[], str]) -> str:
        try:
            return what()
        except Exception:  # noqa: BLE001
            return FAILED

    # -- the scanner's side ------------------------------------------------------------------

    def attach(self, target: Target, end: Callable[[], None]) -> None:
        """A new child. It stands still at once if something is being judged. ``end`` ends it, for
        the case that it does not go on again; it may wait and is not called by a decision."""
        with self._lock:
            self._target, self._end = target, end
            if self._watcher is None:
                watcher = threading.Thread(
                    target=self._watch, name="boundkeep-scan-pause", daemon=True
                )
                try:
                    watcher.start()
                except RuntimeError:  # nobody would look after it: then there is no child
                    self._target = None
                    target.close()
                    raise
                self._watcher = watcher
            self._settle()

    def detach(self) -> None:
        """The child has been ended. It is told to go on all the same, in case it has not."""
        with self._lock:
            target, held = self._target, self._held
            self._target = None
            self._hold(False)
            if target is not None:
                if held:
                    self._call(target.go)
                target.close()

    def problem(self) -> str:
        """What did not work since the last time this was asked: ``""`` or a code."""
        said, self._problem = self._problem, ""
        return said

    def _watch(self) -> None:
        while True:
            time.sleep(self._look_s)
            with self._lock:
                if self._target is None:
                    self._watcher = None
                    return
                well, end = self._settle(), self._end
                if not well:
                    self._problem = NOT_RESUMED
            if not well:
                end()
