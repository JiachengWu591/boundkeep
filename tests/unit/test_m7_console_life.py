"""How long a web console lives, and what it hears when it is over (spec revision 75, §11 "结束").

The daemon counts its own upkeep ticks, not the clock: ``time.monotonic`` is ``GetTickCount64`` on
Windows and goes on while the computer sleeps, so every console was dropped by a sleep of more than
ten seconds (found by the design review, docs/web-threat-model.md 10.4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from boundkeep import protocol
from boundkeep.daemon import webconsole as wc
from boundkeep.web import control as control_module
from tests.helpers.console import Rig
from tests.unit.test_m6_web_console import World, call, mcp

CLICK = "mcp__claude-in-chrome__computer"


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    rig = Rig(tmp_path / "home", monkeypatch)
    rig.start()
    return rig


def _ticks(world: World, count: int) -> None:
    """``count`` turns of the daemon's upkeep, half a second apart."""
    for _ in range(count):
        world.t += 0.5
        world.web.tick()


# --------------------------------------------------------------------------- the sleep


def test_a_console_survives_the_computers_sleep(world: World) -> None:
    world.ready()
    epoch = world.web.state(world.ident)["epoch"]
    world.t += 8 * 3600  # nothing ran meanwhile
    world.web.tick()
    assert world.web.status() == "unlocked"
    assert world.web.view() is not None
    state = world.web.state(world.ident)
    assert (state["epoch"], state["unlocked"]) == (epoch, True)
    assert [r["action"] for r in world.events("console")] == ["open", "unlock"]


def test_the_beat_after_a_sleep_may_come_before_the_first_tick(world: World) -> None:
    world.ready()
    world.t += 60
    assert world.web.state(world.ident)["unlocked"]


def test_questions_do_not_survive_the_sleep(world: World) -> None:
    """They go by the clock as before: the way back is Claude Code's own dialog."""
    world.ready()
    hook = world.waiting(call())
    world.t += 60
    world.web.tick()
    assert world.web.pending(world.ident)["items"] == []
    assert world.web.poll(hook) == "none"


def test_a_page_that_slept_has_to_report_again(world: World) -> None:
    world.ready()
    world.t += 60
    world.pre(call())
    assert world.hook(call())[1] == "none"
    world.web.pending(world.ident)
    world.pre(call(use="toolu_2"))
    assert world.hook(call(use="toolu_2"))[1] == "ask"


# --------------------------------------------------------------------------- silence


def test_silence_is_counted_in_ticks(world: World) -> None:
    world.ready()
    _ticks(world, wc.WEB_SILENT_TICKS - 1)
    assert world.web.status() == "unlocked"
    world.web.state(world.ident)  # a beat starts the count over
    _ticks(world, wc.WEB_SILENT_TICKS - 1)
    assert world.web.status() == "unlocked"
    _ticks(world, 1)
    assert world.web.status() == "closed"
    assert world.events("console")[-1]["reason"] == "the web process stopped"


def test_ten_seconds_of_upkeep_are_the_limit() -> None:
    assert wc.WEB_SILENT_TICKS * wc.TICK_S == 10.0


def test_the_next_console_starts_its_own_count(world: World) -> None:
    world.ready()
    _ticks(world, wc.WEB_SILENT_TICKS - 1)
    world.open(50999)
    _ticks(world, 2)
    assert world.web.status() == "open"


# --------------------------------------------------------------------------- why it is over


def test_a_console_that_is_over_hears_why(world: World) -> None:
    world.ready()
    first = world.ident
    world.open(50999)
    assert world.web.state(first) == {"gone": True, "why": "replaced"}
    second = world.ident
    _ticks(world, wc.WEB_SILENT_TICKS)
    assert world.web.state(second) == {"gone": True, "why": "silent"}
    world.open(51000)
    assert world.web.close(world.ident) == {"closed": True}
    assert world.web.state(world.ident) == {"gone": True, "why": "closed"}
    assert world.web.state(first)["why"] == "replaced"  # still remembered


@pytest.mark.parametrize("ident", ["", "0" * 32, None, 5, "\ud800", ["x"]])
def test_an_unknown_console_hears_only_that(world: World, ident: Any) -> None:
    world.ready()
    assert world.web.state(ident) == {"gone": True, "why": "unknown"}


def test_only_the_last_consoles_are_remembered(world: World) -> None:
    world.open()
    first = world.ident
    for _ in range(wc.ENDED_KEPT + 1):
        world.open()
    assert world.web.state(first)["why"] == "unknown"


def test_every_operation_says_why(world: World) -> None:
    world.ready()
    first, epoch = world.ident, world.web.state(world.ident)["epoch"]
    world.open(50999)
    over = {"gone": True, "why": "replaced"}
    assert world.web.pending(first) == over
    assert world.web.item(first, "r") == over
    assert world.web.decide(first, epoch, "r", "allow") == over
    assert world.web.check(first, epoch) == over
    assert world.web.unlock(first, epoch, 0) == over
    assert world.web.relock(first) == over
    assert world.web.close(first) == over


# --------------------------------------------------------------------------- the console process


def test_a_replaced_console_says_so(rig: Rig) -> None:
    other = control_module.DaemonLink()
    other.open(50999)
    rig.control.beat()
    assert rig.control.over == "replaced"
    assert rig.control.ended.is_set()
    assert "another console was started" in (rig.control.dead or "")
    assert any("another console was started" in line for line in rig.terminal)
    assert rig.control.snapshot()["dead"] == rig.control.dead


def test_a_locked_console_keeps_asking_and_hears_that_it_was_replaced(rig: Rig) -> None:
    rig.send(protocol.EVENT_PRE, mcp(CLICK))
    rig.control.beat()
    locked = rig.control.dead
    assert locked is not None
    assert "browser" in locked
    assert rig.control.over is None
    assert not rig.control.ended.is_set()
    for _ in range(wc.WEB_SILENT_TICKS * 2):
        rig.daemon._web.tick()
        rig.control.beat()
    assert rig.daemon._web.status() == "locked"  # it is still the console
    control_module.DaemonLink().open(50999)
    rig.control.beat()
    assert rig.control.over == "replaced"
    assert "another console was started" in (rig.control.dead or "")


def test_a_locked_console_stays_locked_whatever_it_hears(rig: Rig) -> None:
    token = rig.unlock()
    rig.send(protocol.EVENT_PRE, mcp(CLICK))
    for _ in range(3):
        rig.control.beat()
    assert not rig.control.write_ok(token)
    with pytest.raises(control_module.Refused, match="browser"):
        rig.control.check()


def test_a_locked_console_does_not_mind_an_unreachable_daemon(rig: Rig) -> None:
    rig.send(protocol.EVENT_PRE, mcp(CLICK))
    rig.control.beat()
    rig.reachable = False
    rig.control.beat()
    assert rig.control.over is None


def test_a_console_the_daemon_forgot_hears_it_was_restarted(rig: Rig) -> None:
    rig.daemon._web = type(rig.daemon._web)(rig.daemon._log_console)
    rig.control.beat()
    assert rig.control.over == "unknown"
    assert "restarted" in (rig.control.dead or "")


def test_a_daemon_before_0_3_gives_no_reason(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rig.control.link, "call", lambda _op, **_more: {"gone": True})
    rig.control.beat()
    assert rig.control.over == "unknown"
    assert rig.control.dead == control_module.GONE


def test_what_is_over_is_said_once(rig: Rig) -> None:
    control_module.DaemonLink().open(50999)
    for _ in range(3):
        rig.control.beat()
    assert sum("another console was started" in line for line in rig.terminal) == 1
