"""Shared test configuration.

Markers (see pyproject.toml): ``windows`` / ``posix`` are skipped on the other platform, ``live``
is skipped unless ``--live`` is given, ``e2e`` marks tests that spawn real processes.

Tests never touch the real ``~/.boundkeep`` or ``~/.claude``: use the ``boundkeep_home`` fixture
(or ``tmp_path``) for every file the code under test writes.
"""

from __future__ import annotations

import gc
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "hook_events" / "windows"

# Environment variables that must not leak from the developer's shell into subprocess tests.
# PYTHON*: a global PYTHONIOENCODING once hid a real bug (M0a, docs/hook-behavior.md E18).
_SCRUBBED_PREFIXES = ("PYTHON", "CLAUDE", "BOUNDKEEP", "ANTHROPIC")


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--live",
        action="store_true",
        default=False,
        help="run tests marked 'live' (real external services or a real Claude Code)",
    )
    parser.addoption(
        "--env-probe",
        action="store_true",
        default=False,
        help="report time-budget overruns and PowerShell helper refusals under failing tests "
        "(tests/env_probe.py; CI passes it)",
    )
    parser.addoption(
        "--env-probe-retry",
        action="store_true",
        default=False,
        help="with the probe (implies --env-probe): run once more a test that failed while the "
        "PowerShell helper refused for a reason of timing or the time budget ran out (CI's test "
        "jobs pass it)",
    )


def pytest_configure(config: pytest.Config) -> None:
    retry = bool(config.getoption("--env-probe-retry"))
    if retry or config.getoption("--env-probe"):
        from tests.env_probe import EnvProbe

        config.pluginmanager.register(EnvProbe(retry=retry), "boundkeep-env-probe")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    skip_live = pytest.mark.skip(reason="live test: pass --live to run")
    skip_windows = pytest.mark.skip(reason="needs Windows")
    skip_posix = pytest.mark.skip(reason="needs POSIX")
    for item in items:
        if "live" in item.keywords and not config.getoption("--live"):
            item.add_marker(skip_live)
        if "windows" in item.keywords and sys.platform != "win32":
            item.add_marker(skip_windows)
        if "posix" in item.keywords and sys.platform == "win32":
            item.add_marker(skip_posix)


_frozen_at: str | None = None  # the test file of the last freeze


def pytest_runtest_logstart(location: tuple[str, int | None, str]) -> None:
    """Keep the garbage collector from stopping a test for as long as the normalizer's time budget.

    A shard of the suite holds a million objects after collection and more with every file (the
    policies a test module caches). A full collection walks them all: over 0.1 s on the development
    machine, 0.3 s at the end of a shard, longer on GitHub's runners, against a budget of 0.25 s
    (``event.TIME_BUDGET_S``). The order of the tests is fixed, so it struck the same few tests run
    after run (docs/reports/M8.md, section 11). Before each test file, what is alive is moved out of
    the collector's sight. The daemon holds far less: its full collections take a few milliseconds.
    """
    global _frozen_at
    if location[0] != _frozen_at:
        _frozen_at = location[0]
        gc.collect()  # first, or the garbage would be frozen with the rest
        gc.freeze()


def scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """A copy of the environment without PYTHON*, CLAUDE*, BOUNDKEEP* and ANTHROPIC* variables.

    Keeps what a process needs to start on Windows (SystemRoot, PATH, TEMP, USERPROFILE, ...).
    """
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(_SCRUBBED_PREFIXES)}
    if extra:
        env.update(extra)
    return env


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def fixtures_dir() -> Path:
    """Sanitized real hook events captured in M0a (Windows, Claude Code 2.1.291)."""
    return FIXTURES_DIR


@pytest.fixture
def load_fixture() -> Callable[[str], dict[str, Any]]:
    """``load_fixture("PreToolUse__PowerShell")`` -> the parsed event (fresh copy each call)."""

    def _load(name: str) -> dict[str, Any]:
        data = json.loads((FIXTURES_DIR / f"{name}.json").read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        return data

    return _load


@pytest.fixture
def fixture_bytes() -> Callable[[str], bytes]:
    """The raw UTF-8 bytes of a fixture, as Claude Code would write them to a hook's stdin."""

    def _bytes(name: str) -> bytes:
        return (FIXTURES_DIR / f"{name}.json").read_bytes()

    return _bytes


@pytest.fixture
def boundkeep_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty, not yet created boundkeep home; BOUNDKEEP_HOME points at it for this test."""
    home = tmp_path / "bk-home"
    monkeypatch.setenv("BOUNDKEEP_HOME", str(home))
    monkeypatch.delenv("BOUNDKEEP_LLM_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    return home


@pytest.fixture
def hook_env(boundkeep_home: Path) -> dict[str, str]:
    """Environment for running the hook client or the CLI as a subprocess."""
    return scrubbed_env({"BOUNDKEEP_HOME": str(boundkeep_home)})


@pytest.fixture(autouse=True)
def _english(monkeypatch: pytest.MonkeyPatch) -> None:
    """The web console speaks the display language of Windows (spec revision 75), so the same test
    would read Chinese on one machine and English on another."""
    from boundkeep import apptext

    monkeypatch.setattr(apptext, "system_language", lambda: "en")


@pytest.fixture(scope="session", autouse=True)
def _a_terminal_of_the_user() -> None:
    """The commands that change the gate refuse to run in a process Claude Code started (spec
    revision 76), and the tests may be started from there. For the whole run: module fixtures
    install boundkeep too."""
    from boundkeep import trust

    for name in trust.AGENT_ENV:
        os.environ.pop(name, None)


@pytest.fixture(autouse=True)
def _never_the_users_own_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    """The hook client reports a tool call it cannot read (spec revision 71), so a test that hands
    it one without a home of its own would reach the daemon that guards the person running the
    tests. In this process that endpoint does not exist."""
    from boundkeep.ipc import endpoint

    own = os.path.normcase(os.path.join(os.path.expanduser("~"), ".boundkeep", ""))
    real = endpoint.read_endpoint

    def guarded(path: str) -> Any:
        if os.path.normcase(os.path.abspath(path)).startswith(own):
            raise endpoint.EndpointError("tests do not talk to the real daemon")
        return real(path)

    monkeypatch.setattr(endpoint, "read_endpoint", guarded)


@pytest.fixture(autouse=True)
def _powershell_helper(request: pytest.FixtureRequest) -> None:
    """Make sure the PowerShell parser helper is ready (it needs ~1.5 s to start) before a test
    that may use it; other tests (the helper's own, which fiddle with the shared instance) can leave
    it shut down. Where there is no PowerShell (Linux without ``pwsh``) the helper is simply
    unavailable and PowerShell commands are gray; where there is one, on any platform, it is kept
    warm (GitHub's Ubuntu runners have PowerShell 7: see ``tests/helpers/powershell.py``)."""
    from tests.helpers.powershell import powershell_here

    if request.module.__name__.endswith("test_norm_psparse") or not powershell_here():
        return
    from boundkeep.normalize import psparse

    if psparse.status().get("state") != "ready":
        psparse.reset()
        psparse.warm_up(wait_s=15)
