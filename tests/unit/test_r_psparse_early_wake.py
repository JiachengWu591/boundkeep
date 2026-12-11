"""The PowerShell helper's wake-up timer may fire before its clock reaches the time it was set for.

``time.monotonic`` on Windows before Python 3.13 is ``GetTickCount64`` and moves in steps of
15.6 ms, more than the 10 ms the timer waits past its target. When the timer fired while the
clock still read the earlier step, ``_maybe_start`` saw "too early" and returned, and nothing
scheduled another try: a helper that crashed while idle stayed down until the next request (CI
run 48757396280, Python 3.12, about 1 idle crash in 300 on the development machine). The same
holds for the breaker's cool-down and the unavailable state's retry, which use the same timer.

These tests use a clock that moves in whole seconds and act just after it moved, so the timer
always fires early; the helper must still start once the clock gets there.
"""

from __future__ import annotations

import math
import time
from typing import Any

import pytest

from boundkeep.normalize import psparse
from tests.unit.test_norm_psparse import Spawner, ready_helper, wait_until


class CoarseClock:
    """``time.monotonic()`` rounded down to whole ``step`` seconds."""

    def __init__(self, step: float = 1.0) -> None:
        self.step = step

    def __call__(self) -> float:
        return math.floor(time.monotonic() / self.step) * self.step

    def just_moved(self) -> None:
        """Return right after the clock moved on, so it reads the same for almost a ``step``."""
        start = self()
        while self() == start:
            time.sleep(0.002)


@pytest.fixture
def made() -> Any:
    created: list[psparse.PsHelper] = []

    def make(spawner: Spawner, **kwargs: Any) -> psparse.PsHelper:
        kwargs.setdefault("startup_timeout_s", 2.0)
        helper = psparse.PsHelper(spawner, **kwargs)
        created.append(helper)
        return helper

    yield make
    for helper in created:
        helper.shutdown()


def test_an_idle_crash_is_restarted_when_the_back_off_timer_fires_early(made: Any) -> None:
    clock = CoarseClock()
    spawner = Spawner()
    helper = ready_helper(made, spawner, clock=clock, backoff_initial_s=0.05)
    clock.just_moved()
    spawner.procs[0].kill()  # a crash while nobody is asking; the back-off ends 0.05 s later
    assert wait_until(lambda: spawner.calls == 2 and helper.status()["state"] == "ready", 3)
    assert helper.status()["failures"] == 1
    assert helper.request("ls", budget_s=1)[1] == ()


@pytest.mark.parametrize("wait", ["breaker cool-down", "unavailable retry"])
def test_a_wait_whose_timer_fires_early_is_waited_again(made: Any, wait: str) -> None:
    clock = CoarseClock()
    spawner = Spawner()
    helper = made(spawner, clock=clock)
    clock.just_moved()
    with helper._lock:
        if wait == "breaker cool-down":
            helper._disabled = True
            helper._disabled_until = clock() + 0.05
        else:
            helper._unavailable = "PowerShell or the helper script was not found"
            helper._unavail_until = clock() + 0.05
    helper._schedule_start()
    assert spawner.calls == 0  # its time has not come
    assert wait_until(lambda: spawner.calls == 1 and helper.status()["state"] == "ready", 3)


def test_a_wake_up_that_finds_the_child_dead_and_opens_the_breaker_waits_for_the_cool_down(
    made: Any,
) -> None:
    spawner = Spawner()
    helper = ready_helper(made, spawner, max_failures=1, breaker_cooldown_s=0.2)
    dead = spawner.procs[0]
    dead.returncode = 1  # dead, but its output has not ended: the reader has not noticed yet
    helper._on_wake()
    assert helper.status()["state"] == "disabled"
    # the probe after the cool-down starts on its own, without a request
    assert wait_until(lambda: spawner.calls == 2 and helper.status()["state"] == "ready", 3)
    dead.kill()


def test_a_wake_up_with_nothing_to_start_sets_no_new_timer(made: Any) -> None:
    spawner = Spawner()
    helper = ready_helper(made, spawner)
    helper._on_wake()  # the child is alive and young: nothing is wanted
    assert helper._wake is None
    assert spawner.calls == 1
    helper.shutdown()
    helper._on_wake()  # closed: nothing is wanted either
    assert helper._wake is None
    assert spawner.calls == 1
