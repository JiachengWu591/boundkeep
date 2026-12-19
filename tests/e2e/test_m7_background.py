"""The background daemon with real processes: started, asked, stopped, and what it leaves behind
(spec revision 75, §11). Throwaway profiles only, as in ``test_cli_flow``."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from boundkeep import background, paths
from boundkeep.daemon.lifecycle import lock_held, process_alive, read_pid
from boundkeep.ipc import client as ipc_client
from tests.e2e.test_cli_flow import Machine, decision_of

pytestmark = pytest.mark.e2e


class Background:
    """``background.ensure_daemon`` for a throwaway profile, and nothing left running after."""

    def __init__(self, machine: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
        self.machine, self.home = machine, str(machine.home)
        assert machine.init().returncode == 0
        # what the code under test takes from its own process: the throwaway profile's
        monkeypatch.setattr(background.os, "environ", dict(machine.env))

    def start(self) -> background.Started:
        return background.ensure_daemon(self.home, wait_s=30)

    @property
    def log(self) -> str:
        return Path(paths.serve_log_file(self.home)).read_text(encoding="utf-8")

    def end(self) -> None:
        pid = read_pid(paths.pid_file(self.home))
        if pid is None or not process_alive(pid):
            return
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/t", "/f", "/pid", str(pid)], capture_output=True)
        else:
            with contextlib.suppress(OSError):
                os.kill(pid, 9)


@pytest.fixture
def running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Background]:
    lab = Background(Machine(tmp_path), monkeypatch)
    try:
        yield lab
    finally:
        lab.end()


def test_start_use_and_stop(running: Background) -> None:
    machine = running.machine
    started = running.start()
    assert started.status is not None, started.tail
    assert not started.was_running
    assert started.status["mode"] == "enforce"
    assert (
        decision_of(machine.hook("PreToolUse", machine.pre_event("echo BOUNDKEEP_CANARY")))[
            "permissionDecision"
        ]
        == "deny"
    )
    again = running.start()
    assert again.was_running
    assert "starting" in running.log
    assert "listening on" in running.log
    assert "Ctrl+C" not in running.log

    stopped = machine.cli("stop")
    assert (stopped.returncode, stopped.stderr) == (0, "")
    assert "is stopped" in stopped.stdout
    assert not lock_held(paths.lock_file(running.home))
    assert not os.path.exists(paths.console_key_file(running.home))
    last = [r for r in machine.log_records() if r.get("event") == "daemon"][-1]
    assert (last["action"], last["reason"]) == ("stop", "boundkeep stop")
    with pytest.raises(ipc_client.DaemonUnavailable):
        machine.ping()
    asked = decision_of(machine.hook("PreToolUse", machine.pre_event("Get-ChildItem")))
    assert asked["permissionDecision"] == "ask"
    nothing = machine.cli("stop")
    assert nothing.returncode == 0
    assert "no boundkeep daemon" in nothing.stdout


def test_a_page_read_while_it_was_stopped_is_not_forgotten(running: Background) -> None:
    """Review MH-3 with real processes: the hook leaves word, the next daemon takes it in."""
    machine = running.machine
    trusted = json.dumps(str(machine.project))
    policy = Path(paths.policy_file(running.home))
    text = policy.read_text(encoding="utf-8")
    policy.write_text(f"{text}\ntrusted_projects: [{trusted}]\n", encoding="utf-8")
    (machine.project / "test_x.py").write_text("", encoding="utf-8")

    def event(name: str, **more: object) -> bytes:
        body = {"hook_event_name": name, "session_id": "s-missed", "cwd": str(machine.project)}
        return json.dumps({**body, **more}).encode("utf-8")

    def pytest_asks() -> bool:
        given = {"command": "pytest -q", "description": "x"}
        done = machine.hook(
            "PreToolUse",
            event("PreToolUse", tool_name="Bash", tool_use_id="toolu_p", tool_input=given),
        )
        assert done.returncode == 0, done.stderr
        return bool(done.stdout.strip())

    assert running.start().status is not None
    assert machine.hook("SessionStart", event("SessionStart", source="startup")).returncode == 0
    assert not pytest_asks()
    assert machine.cli("stop").returncode == 0
    page = event(
        "PreToolUse",
        tool_name="WebFetch",
        tool_use_id="toolu_w",
        tool_input={"url": "https://example.com/CANARY", "prompt": "x"},
    )
    assert decision_of(machine.hook("PreToolUse", page))["permissionDecision"] == "ask"
    (left,) = Path(paths.missed_dir(running.home)).iterdir()
    assert "CANARY" not in left.read_text(encoding="ascii")

    assert running.start().status is not None
    assert list(Path(paths.missed_dir(running.home)).iterdir()) == []
    assert pytest_asks()
    assert "went by without this daemon" in running.log


def test_a_planted_module_is_not_run(running: Background) -> None:
    """Threat S8, measured before: without ``-P`` a ``json.py`` in the current directory is run
    as the standard library's, with ``-P`` alone one that ``PYTHONPATH`` leads to."""
    planted = running.machine.root / "planted"
    planted.mkdir()
    marks = [planted / "ran", Path(running.home) / "ran"]
    for folder, mark in zip([planted, Path(running.home)], marks, strict=True):
        (folder / "json.py").write_text(
            f"open({str(mark)!r}, 'w').close()\nraise SystemExit(7)\n", encoding="utf-8"
        )
    background.os.environ["PYTHONPATH"] = str(planted)
    started = running.start()
    assert started.status is not None, started.tail
    assert [m for m in marks if m.exists()] == []
    # the control: the same files do run without the two flags
    plain = [sys.executable, "-m", "boundkeep", "--version"]
    for cwd, env in (
        (running.home, running.machine.env),
        (str(running.machine.project), {**running.machine.env, "PYTHONPATH": str(planted)}),
    ):
        done = subprocess.run(plain, cwd=cwd, env=env, capture_output=True, timeout=60)
        assert done.returncode == 7
    assert all(m.exists() for m in marks)


def test_what_goes_wrong_is_in_the_log(running: Background) -> None:
    Path(paths.endpoint_file(running.home)).write_text("{}", encoding="utf-8")
    started = running.start()
    assert started.status is None
    assert any("endpoint" in line for line in started.tail), started.tail


def test_a_daemon_that_fails_to_import_says_so_too(
    running: Background, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing of boundkeep has run yet then: only the standard error can tell."""
    argv = [sys.executable, "-E", "-P", "-c", "import no_such_module"]
    monkeypatch.setattr(background, "serve_argv", lambda _home: argv)
    started = running.start()
    assert started.status is None
    assert any("no_such_module" in line for line in started.tail), started.tail


def test_stopping_while_a_call_is_judged_asks(running: Background) -> None:
    """The hook gets no answer, or an error, and both mean ask; none of them lets a call pass that
    is asked about when the daemon runs."""
    machine = running.machine
    assert running.start().status is not None
    answers: list[str] = []
    stop = threading.Event()

    def keep_asking() -> None:
        while not stop.is_set():
            done = machine.hook("PreToolUse", machine.pre_event("npm publish"))
            answers.append(json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"])

    threads = [threading.Thread(target=keep_asking) for _ in range(4)]
    for thread in threads:
        thread.start()
    time.sleep(1.0)
    stopped = machine.cli("stop")
    time.sleep(0.5)
    stop.set()
    for thread in threads:
        thread.join(60)
    assert stopped.returncode == 0, stopped.stderr
    assert len(answers) >= 8
    assert set(answers) <= {"ask", "deny"}
    assert answers[-1] == "ask"
