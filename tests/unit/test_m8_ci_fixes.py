"""What the first run of M8 on Linux showed (CI, 2026-12-24): a child that was ended because it
talked without being asked stayed in the system's list until the next document came. It is collected
at once now, and from then on nothing is sent to its number: it may belong to somebody else."""

from __future__ import annotations

import io
import os
import signal
import subprocess
import threading
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from boundkeep.scan import client
from boundkeep.scan.document import NOTHING_FOUND
from boundkeep.scan.pause import DONE, GONE, Group, Pause
from tests.helpers.scan import Rig, on, wait_for
from tests.unit.test_m8_scanner import reasons

STOP, GO = 19, 18


class Process:
    """What ``_Child`` needs of a ``Popen``. ``returncode`` is None until somebody has asked."""

    pid = 77
    returncode: int | None = None

    def kill(self) -> None:
        pass

    def wait(self, timeout: float) -> int:
        self.returncode = -9
        return -9


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int]]:
    """The signals that went to a process group. No real one is sent, on no system."""
    signals: list[tuple[int, int]] = []
    monkeypatch.setattr(signal, "SIGSTOP", STOP, raising=False)
    monkeypatch.setattr(signal, "SIGCONT", GO, raising=False)
    monkeypatch.setattr(os, "killpg", lambda pid, sig: signals.append((pid, sig)), raising=False)
    return signals


def posix_child(pause: Pause) -> Any:
    """A child as it is on Linux, without a job object, around a process that does not exist."""
    child: Any = object.__new__(client._Child)
    child._proc, child._pause, child._job = Process(), pause, None
    child._mutex, child._closed, child.why = threading.Lock(), False, ""
    return child


def test_a_child_that_was_ended_is_collected_though_nobody_asks(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    try:
        rig.scanner.configure(on())
        assert reasons(rig.scan("later")) == [(NOTHING_FOUND, "")]
        child = rig.scanner._child
        assert child is not None
        wait_for(lambda: child._proc.returncode is not None, "the child to be collected", 10)
        assert child.talked
    finally:
        rig.scanner.close()


def talking_child() -> Any:
    child = posix_child(Pause())
    child._proc.stdout = io.BytesIO(b"not asked for\n" * (client.MAX_UNREAD + 1))
    child._cond, child.lines = threading.Condition(), deque()
    child.ended = child.talked = False
    return child


def test_whoever_ends_it_collects_it(sent: list[tuple[int, int]]) -> None:
    child = talking_child()
    child._read()
    assert (child.talked, child.ended, len(sent)) == (True, True, 1)
    assert child._proc.returncode == -9


def test_one_that_does_not_end_in_time_is_left_to_the_next_document(
    sent: list[tuple[int, int]],
) -> None:
    def wait(timeout: float) -> int:
        raise subprocess.TimeoutExpired("child", timeout)

    child = talking_child()
    child._proc.wait = wait
    child._read()  # the thread that reads ends without an error
    assert child._proc.returncode is None
    child.kill()
    assert len(sent) == 2  # its number is still its own


def test_a_collected_child_is_not_killed_again(sent: list[tuple[int, int]]) -> None:
    child = posix_child(Pause())
    child.kill()
    assert sent == [(77, getattr(signal, "SIGKILL", signal.SIGTERM))]
    child._proc.returncode = -9
    child.kill("stopped")
    assert len(sent) == 1
    assert child.why == "stopped"  # it still says who wanted it gone


def test_a_call_that_is_judged_stops_the_child_only_while_it_is_there(
    sent: list[tuple[int, int]],
) -> None:
    pause = Pause()
    child = posix_child(pause)
    child.met(77)
    try:
        with pause.judging():
            assert sent == [(77, STOP)]
        assert sent == [(77, STOP), (77, GO)]
        child._proc.returncode = -9
        with pause.judging():
            pass
        assert len(sent) == 2
        assert pause.problem() == ""  # and that is no fault of the pause
    finally:
        pause.detach()


def test_a_child_collected_while_it_stands_still_counts_as_going_on(
    sent: list[tuple[int, int]],
) -> None:
    pause = Pause()
    child = posix_child(pause)
    child.met(77)
    try:
        with pause.judging():
            child._proc.returncode = -9
        assert sent == [(77, STOP)]
        assert not pause._held
        assert pause.problem() == ""
    finally:
        pause.detach()


def test_the_group_asks_each_time(sent: list[tuple[int, int]]) -> None:
    gone: list[bool] = []
    collected: Callable[[], bool] = lambda: bool(gone)  # noqa: E731
    group = Group(77, collected)
    assert (group.stop(), group.go()) == (DONE, DONE)
    gone.append(True)
    assert (group.stop(), group.go()) == (GONE, GONE)
    assert sent == [(77, STOP), (77, GO)]
