"""What the runs of M8 on GitHub showed.

The first one on Linux (2026-12-24): a child that was ended because it talked without being asked
stayed in the system's list until the next document came. It is collected at once now, and from then
on nothing is sent to its number: it may belong to somebody else.

The full matrix (2026-12-25, Windows, Python 3.12): a child that was ended because its time was up
was once taken for one that had ended by itself, because the timer had woken a moment before the
clock was there. The guard says now that it was the one."""

from __future__ import annotations

import dataclasses
import io
import os
import signal
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from boundkeep.scan import client
from boundkeep.scan.document import FOUND, NOT_SCANNED, NOTHING_FOUND, PAUSED
from boundkeep.scan.pause import DONE, GONE, Group, Pause
from tests.helpers.scan import QUICK, Rig, doc, on, wait_for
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


# -- the time was up, and the timer knew it before the clock did -----------------------------------


@pytest.fixture
def early(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every timer wakes a tenth of a second before its time. Real ones are up to 15 ms early, and
    only now and then."""

    class Early(threading.Timer):
        def __init__(self, interval: float, function: Callable[..., Any], *more: Any) -> None:
            super().__init__(max(interval - 0.1, 0.0), function, *more)

    monkeypatch.setattr(threading, "Timer", Early)


@pytest.fixture
def scanning(tmp_path: Path) -> Iterator[Callable[..., Rig]]:
    rigs: list[Rig] = []

    def made(plan: dict[str, Any] | None = None, **options: Any) -> Rig:
        rigs.append(Rig(tmp_path / f"home{len(rigs)}", **options))
        rigs[-1].plan(**(plan or {}))
        return rigs[-1]

    yield made
    for rig in rigs:
        rig.scanner.close()


@pytest.mark.usefixtures("early")
def test_loading_that_does_not_end_is_told_as_that(scanning: Callable[..., Rig]) -> None:
    """It was ``worker-exited``, and those that waited each cost another child and its limit."""
    rig = scanning({"hang": ["scan"]}, times=dataclasses.replace(QUICK, load=0.7))
    rig.scanner.configure(on())
    for n in range(3):
        rig.scanner.submit(doc(f"score 0.{n}"))
    assert reasons(rig.wait(3)) == [(NOT_SCANNED, "load-timeout")] * 3
    assert (rig.scanner._failures, len(rig.starts())) == (1, 1)


@pytest.mark.usefixtures("early")
@pytest.mark.parametrize("reads", [True, False])
def test_a_document_that_takes_too_long_is_told_as_that(
    scanning: Callable[..., Rig], reads: bool
) -> None:
    """The child does not answer, or does not even read: then the write itself waits."""
    rig = scanning()
    rig.scanner.configure(on())
    assert rig.scan("score 0.5" if reads else "last")[0].result == NOTHING_FOUND
    rig.scanner.submit(doc("hang" if reads else "x" * 200_000))
    rig.scanner.submit(doc("score 0.97"))
    assert reasons(rig.wait(3)[1:]) == [(NOT_SCANNED, "timeout"), (FOUND, "")]


@pytest.mark.usefixtures("early")
def test_a_step_that_was_held_up_is_no_failure_either(
    scanning: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = scanning({"hang": ["scan"]}, times=dataclasses.replace(QUICK, load=0.7))
    monkeypatch.setattr(rig.scanner, "_stood_still", lambda *_a: True)
    rig.scanner.configure(on())
    rig.until("idle")
    for n in range(2):
        rig.scanner.submit(doc(f"score 0.{n}"))
    assert reasons(rig.wait(2)) == [(NOT_SCANNED, PAUSED)] * 2
    assert (rig.scanner._failures, rig.scanner._start_at) == (0, 0.0)


@pytest.mark.usefixtures("early")
def test_a_check_that_was_held_up_is_tried_again(
    scanning: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = scanning({"hang": ["check"]}, times=dataclasses.replace(QUICK, check=0.7))
    monkeypatch.setattr(rig.scanner, "_stood_still", lambda *_a: True)
    rig.scanner.configure(on())
    wait_for(lambda: rig.scanner._check_at > 0 or rig.scanner._code != "", "the end of the check")
    assert (rig.scanner.status(), rig.scanner._code) == ("checking", "")


@pytest.mark.usefixtures("early")
def test_a_child_somebody_else_wanted_gone_did_not_run_out_of_time(
    scanning: Callable[..., Rig],
) -> None:
    """The scan is turned off at the very moment the time is up: whoever ended it says why."""
    rig = scanning()
    rig.scanner.configure(on())
    assert rig.scan("score 0.5")[0].result == NOTHING_FOUND
    child = rig.scanner._child
    assert child is not None
    child.why = "turned-off"
    with pytest.raises(client._Gone):
        rig.scanner._exchange(child, {"n": 2, "text": "hang"}, 2, 4, 0.5)


def test_a_child_that_ends_by_itself_just_when_the_time_is_up(
    scanning: Callable[..., Rig],
) -> None:
    """The other way round: the clock is past the limit, but nobody ended the child for that."""
    watched: list[Any] = []

    def clock() -> float:
        return time.monotonic() + (100.0 if any(child.ended for child in watched) else 0.0)

    rig = scanning(clock=clock)
    rig.scanner.configure(on())
    assert rig.scan("score 0.5")[0].result == NOTHING_FOUND
    watched.append(rig.scanner._child)
    assert reasons(rig.scan("exit")) == [(NOT_SCANNED, "worker-exited")]
    assert clock() > time.monotonic() + 50  # it was past the limit when the end was noticed
    assert rig.scanner._failures == 1
