"""The test process keeps the garbage collector's pauses short (tests/conftest.py): before each test
file, what is alive is moved out of the collector's sight. Without it a full collection of the
million objects a shard holds stopped the same few tests past the normalizer's time budget, run
after run (docs/reports/M8.md, section 11)."""

from __future__ import annotations

import gc
from types import SimpleNamespace

import pytest

import tests.conftest as conftest


def test_the_collector_does_not_walk_the_collected_tests(request: pytest.FixtureRequest) -> None:
    """In this very run: a full collection no longer sees the tests pytest collected."""
    assert gc.isenabled()  # frozen, not switched off: what the tests leave is still collected
    known = {id(obj) for obj in gc.get_objects()}
    items = request.session.items
    assert items
    assert [item.nodeid for item in items if id(item) in known] == []


def test_what_is_alive_is_frozen_once_per_test_file(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    recorder = SimpleNamespace(
        collect=lambda: calls.append("collect"), freeze=lambda: calls.append("freeze")
    )
    monkeypatch.setattr(conftest, "gc", recorder)
    monkeypatch.setattr(conftest, "_frozen_at", None)

    conftest.pytest_runtest_logstart(("tests/unit/test_a.py", 1, "test_one"))
    assert calls == ["collect", "freeze"]  # in this order, or the garbage is frozen too
    conftest.pytest_runtest_logstart(("tests/unit/test_a.py", 9, "test_two"))
    assert calls == ["collect", "freeze"]
    conftest.pytest_runtest_logstart(("tests/unit/test_b.py", 1, "test_one"))
    assert calls == ["collect", "freeze"] * 2
