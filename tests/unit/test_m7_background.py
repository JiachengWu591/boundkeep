"""The daemon without a window, ``boundkeep stop`` and what ``ping`` says (spec revision 75)."""

from __future__ import annotations

import argparse
import io
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from boundkeep import __version__, background, install, paths, trust
from boundkeep.daemon.lifecycle import SingleInstance, lock_held
from boundkeep.daemon.webconsole import PAGE_SILENT_S
from boundkeep.ipc import client as ipc_client
from tests.helpers.console import Rig
from tests.unit.test_m6_daemon_console import LLM, Gate

ARGS = argparse.Namespace()


@pytest.fixture
def gate(tmp_path: Path) -> Gate:
    return Gate(tmp_path / "home")


@pytest.fixture(autouse=True)
def _outside_claude_code(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in trust.AGENT_ENV:
        monkeypatch.delenv(name, raising=False)


def status(gate: Gate) -> dict[str, str]:
    return background.status_fields(gate.send("ping", {}).reason)


# --------------------------------------------------------------------------- ping


def test_ping_says_what_the_home_page_needs(gate: Gate) -> None:
    said = status(gate)
    assert said["version"] == __version__
    assert said["llm_key"] == "-"
    assert said["project_marks"] == "0"
    assert said["web_page"] == "-"
    assert said["mode"] == "enforce"


def test_ping_says_whether_the_page_reports(gate: Gate) -> None:
    gate.open()
    assert status(gate)["web_page"] == "no"
    gate.console("pending")
    assert status(gate)["web_page"] == "yes"
    console = gate.daemon._web._console
    assert console is not None
    assert console.page_at is not None
    console.page_at -= PAGE_SILENT_S + 1
    assert status(gate)["web_page"] == "no"
    gate.console("close")
    assert status(gate)["web_page"] == "-"


@pytest.mark.parametrize(
    ("value", "said"),
    [(None, "missing"), ("", "missing"), ("two words", "missing"), ("not-a-real-key-1", "set")],
)
def test_ping_says_whether_there_is_a_key_and_nothing_of_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None, said: str
) -> None:
    monkeypatch.delenv("BK_TEST_NO_SUCH_KEY", raising=False)
    if value is not None:
        monkeypatch.setenv("BK_TEST_NO_SUCH_KEY", value)
    gate = Gate(tmp_path / "home")
    gate.policy.write_text("version: 1\nmode: enforce\nrules: []\n" + LLM, encoding="utf-8")
    reason = gate.send("ping", {}).reason
    assert background.status_fields(reason)["llm_key"] == said
    if value:
        assert value not in reason


def test_ping_counts_the_marked_projects(gate: Gate) -> None:
    assert gate.daemon._session.mark_written(["c:/a", "c:/b"], sources=["WebFetch"])
    assert status(gate)["project_marks"] == "2"


def test_a_count_that_cannot_be_read_is_not_a_number(
    gate: Gate, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate.daemon._session.close()
    assert status(gate)["project_marks"] == "-"


def test_the_configuration_directory_stays_last(
    gate: Gate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``doctor`` reads it up to the end; its value can hold anything a path can."""
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "D:\\x; version=9; y")
    said = status(gate)
    assert said["config_dir"] == "D:\\x; version=9; y"
    assert said["version"] == __version__


def test_a_broken_policy_is_told_apart(gate: Gate) -> None:
    gate.policy.write_text("mode: [", encoding="utf-8")
    said = status(gate)
    assert said["policy_error"]
    assert said["config_dir"] == "-"


# --------------------------------------------------------------------------- the operation


def test_stop_needs_the_key(gate: Gate) -> None:
    for key in ("", "x", gate.key[:-1]):
        answer = gate.send("console", {"key": key, "op": "stop"})
        assert (answer.ok, answer.error) == (False, "refused")
    assert gate.daemon._stopped_by is None


def test_stop_without_a_serve_loop_says_so(gate: Gate) -> None:
    assert gate.console("stop") == {"stopping": False}


def test_stop_does_not_need_a_console(gate: Gate) -> None:
    """Nor does it take one away before the daemon ends."""
    gate.ready()
    gate.console("stop", console="")
    assert gate.daemon._web.status() == "unlocked"


# --------------------------------------------------------------------------- the command


def test_stop_is_not_for_claude_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig = Rig(tmp_path / "home", monkeypatch)
    for name in trust.AGENT_ENV:
        monkeypatch.setenv(name, "1")
        assert background.cmd_stop(ARGS) == background.EXIT_PROBLEM
        assert name in capsys.readouterr().err
        monkeypatch.delenv(name)
    assert rig.daemon._stopped_by is None


def test_nothing_to_stop(boundkeep_home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert background.cmd_stop(ARGS) == background.EXIT_OK
    assert "no boundkeep daemon is running" in capsys.readouterr().out
    assert not boundkeep_home.exists()  # asking leaves nothing behind


class Held:
    """A home whose lock is held by this process, as a daemon holds it."""

    def __init__(self, home: Path) -> None:
        self.lock = SingleInstance(paths.lock_file(str(home)), paths.pid_file(str(home)))
        self.lock.acquire()


@pytest.fixture
def held(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    rig = Rig(tmp_path / "home", monkeypatch)
    lock = Held(rig.home).lock
    yield rig, lock
    lock.release()


def test_stop_waits_for_the_lock(
    held: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig, lock = held
    asked: list[int] = []

    def ending() -> dict[str, Any]:
        asked.append(1)
        return {"stopping": True}

    monkeypatch.setattr(rig.daemon, "_stop_serving", ending)
    naps: list[float] = []

    def nap(seconds: float) -> None:
        naps.append(seconds)
        if len(naps) == 3:
            lock.release()

    monkeypatch.setattr(background.time, "sleep", nap)
    assert background.cmd_stop(ARGS) == background.EXIT_OK
    said = capsys.readouterr().out
    assert asked == [1]
    assert len(naps) == 3
    assert "is stopped" in said
    assert "every tool call asks" in said


def test_a_daemon_that_does_not_end_is_left_to_the_user(
    held: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig, _lock = held
    monkeypatch.setattr(rig.daemon, "_stop_serving", lambda: {"stopping": True})
    monkeypatch.setattr(background, "STOP_WAIT_S", 0.3)
    assert background.cmd_stop(ARGS) == background.EXIT_PROBLEM
    said = capsys.readouterr()
    assert "stopped" not in said.out
    assert str(os.getpid()) in said.err
    assert ("Stop-Process" if os.name == "nt" else "kill") in said.err


def test_an_older_daemon_is_left_to_the_user(
    held: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """0.2.x answers an operation it does not know, and its console stays as it was."""
    rig, _lock = held
    rig.start()
    monkeypatch.setattr(rig.daemon, "_stop_serving", lambda: {"error": "op"})
    assert background.cmd_stop(ARGS) == background.EXIT_PROBLEM
    said = capsys.readouterr().err
    assert "does not know how to stop itself" in said
    assert f"process {os.getpid()}" in said
    assert rig.daemon._web.status() == "open"


@pytest.mark.parametrize("broken", ["key", "silent"])
def test_a_daemon_that_cannot_be_asked_is_left_to_the_user(
    held: Any, capsys: pytest.CaptureFixture[str], broken: str
) -> None:
    rig, _lock = held
    if broken == "key":
        os.unlink(paths.console_key_file(str(rig.home)))
    else:
        rig.reachable = False
    assert background.cmd_stop(ARGS) == background.EXIT_PROBLEM
    assert f"process {os.getpid()}" in capsys.readouterr().err


def test_a_process_number_nobody_has_is_not_shown(
    held: Any, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig, _lock = held
    rig.reachable = False
    monkeypatch.setattr(background, "process_alive", lambda _pid: False)
    assert background.cmd_stop(ARGS) == background.EXIT_PROBLEM
    said = capsys.readouterr().err
    assert str(os.getpid()) not in said
    assert "Task Manager" in said


def test_who_holds_the_lock(tmp_path: Path) -> None:
    lock = str(tmp_path / "serve.lock")
    assert not lock_held(lock)
    assert not os.path.exists(lock)
    with SingleInstance(lock, str(tmp_path / "serve.pid")):
        assert lock_held(lock)
        assert lock_held(lock)
    assert not lock_held(lock)
    with SingleInstance(lock, str(tmp_path / "serve.pid")):
        pass  # asking did not keep it


# --------------------------------------------------------------------------- how it is started


def test_the_command_line_takes_no_module_from_elsewhere(boundkeep_home: Path) -> None:
    argv = background.serve_argv(str(boundkeep_home))
    assert argv[0] == sys.executable
    assert argv[1:5] == ["-E", "-P", "-m", "boundkeep"]
    assert argv[5:] == ["--home", str(boundkeep_home), "serve", "--background"]


def _record(home: Path, settings: str, scope: str = "user") -> None:
    record = install.InstallRecord(
        settings_path=settings,
        scope=scope,
        created_file=False,
        hook_command="C:\\x\\boundkeep-hook.exe",
        hook_args=(),
        post_matcher="*",
        installed_at="2026-12-18T00:00:00Z",
    )
    home.mkdir(parents=True, exist_ok=True)
    path = paths.manifest_file(str(home))
    install.save_manifest(path, [*install.load_manifest(path), record])


def test_the_configuration_directory_of_the_install_is_filled_in(
    tmp_path: Path, boundkeep_home: Path
) -> None:
    other = tmp_path / "config"
    _record(boundkeep_home, str(tmp_path / "proj" / ".claude" / "settings.json"), "project")
    assert "CLAUDE_CONFIG_DIR" not in background.daemon_env({"A": "1"}, str(boundkeep_home))
    _record(boundkeep_home, str(other / "settings.json"))
    assert background.daemon_env({"A": "1"}, str(boundkeep_home)) == {
        "A": "1",
        "CLAUDE_CONFIG_DIR": str(other),
    }


def test_a_configuration_directory_that_is_set_stays(tmp_path: Path, boundkeep_home: Path) -> None:
    _record(boundkeep_home, str(tmp_path / "config" / "settings.json"))
    env = {"CLAUDE_CONFIG_DIR": "D:\\mine"}
    assert background.daemon_env(env, str(boundkeep_home)) == env


def test_the_usual_directory_needs_nothing(boundkeep_home: Path) -> None:
    _record(boundkeep_home, os.path.join(os.path.expanduser("~"), ".claude", "settings.json"))
    assert background.daemon_env({}, str(boundkeep_home)) == {}


def test_a_damaged_manifest_fills_in_nothing(boundkeep_home: Path) -> None:
    boundkeep_home.mkdir()
    Path(paths.manifest_file(str(boundkeep_home))).write_text("{", encoding="utf-8")
    assert background.daemon_env({}, str(boundkeep_home)) == {}


class FakeChild:
    def __init__(self, returncode: int | None) -> None:
        self.returncode = returncode

    def poll(self) -> int | None:
        return self.returncode


@pytest.fixture
def spawned(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """``Popen`` records what it was given, writes a line as the child would, and starts nothing."""
    seen: dict[str, Any] = {"returncode": None, "says": b"it is going wrong\n"}

    def popen(argv: list[str], **more: Any) -> FakeChild:
        seen.update(argv=argv, **more)
        os.write(more["stderr"], seen["says"])
        return FakeChild(seen["returncode"])

    monkeypatch.setattr(background.subprocess, "Popen", popen)
    monkeypatch.setattr(background.time, "sleep", lambda _s: None)
    return seen


def test_a_daemon_that_answers_is_used(
    spawned: dict[str, Any], boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(background, "ping", lambda *_a, **_k: {"mode": "enforce"})
    started = background.ensure_daemon(str(boundkeep_home))
    assert (started.status, started.was_running) == ({"mode": "enforce"}, True)
    assert "argv" not in spawned
    assert not boundkeep_home.exists()


def test_a_daemon_is_started_without_a_window(
    spawned: dict[str, Any], boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers: list[dict[str, str] | None] = [None, None, {"mode": "enforce"}]
    monkeypatch.setattr(background, "ping", lambda *_a, **_k: answers.pop(0))
    started = background.ensure_daemon(str(boundkeep_home))
    assert (started.status, started.was_running) == ({"mode": "enforce"}, False)
    assert spawned["argv"] == background.serve_argv(str(boundkeep_home))
    assert spawned["cwd"] == str(boundkeep_home)
    if os.name == "nt":
        assert spawned["creationflags"] == 0x08000000  # CREATE_NO_WINDOW
    assert spawned["stdin"] == background.subprocess.DEVNULL
    with pytest.raises(OSError):  # noqa: PT011 - any: the log is not left open here
        os.fstat(spawned["stdout"])


def test_a_daemon_that_gives_up_shows_the_end_of_its_log(
    spawned: dict[str, Any], boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = Path(paths.serve_log_file(str(boundkeep_home)))
    log.parent.mkdir(parents=True)
    log.write_text("of an earlier run\n", encoding="utf-8")
    spawned["returncode"] = 1
    monkeypatch.setattr(background, "ping", lambda *_a, **_k: None)
    started = background.ensure_daemon(str(boundkeep_home))
    assert started.status is None
    assert started.tail == ("it is going wrong",)


def test_another_daemon_that_was_faster_is_used(
    spawned: dict[str, Any], boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spawned["returncode"] = 1
    answers: list[dict[str, str] | None] = [None, None, {"mode": "enforce"}]
    monkeypatch.setattr(background, "ping", lambda *_a, **_k: answers.pop(0))
    assert background.ensure_daemon(str(boundkeep_home)).status == {"mode": "enforce"}


def test_a_daemon_that_never_answers_is_given_up(
    spawned: dict[str, Any], boundkeep_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(background, "ping", lambda *_a, **_k: None)
    started = background.ensure_daemon(str(boundkeep_home), wait_s=0.2)
    assert started.status is None
    assert started.tail == ("it is going wrong",)


def test_a_ping_nobody_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert background.ping(str(tmp_path)) is None  # no endpoint
    rig = Rig(tmp_path / "home", monkeypatch)
    assert (background.ping(str(rig.home)) or {})["mode"] == "enforce"
    rig.reachable = False
    assert background.ping(str(rig.home)) is None

    def late(*_a: Any, **_k: Any) -> bytes:
        raise ipc_client.DaemonTimeout("no response before the deadline")

    monkeypatch.setattr(ipc_client, "call", late)
    assert background.ping(str(rig.home)) is None


# --------------------------------------------------------------------------- serve.log


def test_a_full_log_is_turned_over_once(boundkeep_home: Path) -> None:
    home = str(boundkeep_home)
    log = Path(paths.serve_log_file(home))
    os.close(background._open_log(home))
    os.close(background._open_log(home))
    assert log.read_text(encoding="utf-8").count("starting") == 2
    log.write_bytes(b"x" * background.LOG_BYTES)
    os.close(background._open_log(home))
    old = Path(f"{log}.1")
    assert old.stat().st_size == background.LOG_BYTES
    assert log.read_text(encoding="utf-8").count("starting") == 1
    log.write_bytes(b"y" * background.LOG_BYTES)
    os.close(background._open_log(home))
    assert old.read_bytes()[:1] == b"y"  # one old one is kept
    assert sorted(p.name for p in log.parent.iterdir()) == ["serve.log", "serve.log.1"]


def test_the_log_is_private(boundkeep_home: Path) -> None:
    from boundkeep import fsperm

    home = str(boundkeep_home)
    os.close(background._open_log(home))
    assert [
        p for p in fsperm.check_private(paths.serve_log_file(home)) if p.severity == "error"
    ] == []


def test_the_tail_is_safe_to_print(boundkeep_home: Path) -> None:
    home = str(boundkeep_home)
    os.close(background._open_log(home))
    with open(paths.serve_log_file(home), "ab") as handle:
        handle.write("\n\x1b[2J\u202eevil\n".encode() + b"\xff\n" + b"z" * 1000 + b"\n")
    *_start, shown, odd, long = background.log_tail(home)
    assert shown == "?[2J?evil"
    assert odd == "\ufffd"
    assert len(long) == 303
    assert background.log_tail(str(boundkeep_home / "none")) == ()


def test_one_run_writes_a_bounded_amount() -> None:
    sink = io.StringIO()
    stream = background.Bounded(sink, limit=20)  # type: ignore[arg-type]
    assert stream.write("12345678\n") == 9
    stream.write("\u4e00" * 3)
    assert sink.getvalue() == "12345678\n\u4e00\u4e00\u4e00"
    stream.write("abc")  # 21 bytes
    stream.write("more")
    stream.write("")
    said = sink.getvalue()
    assert said.count("nothing more goes into this file") == 1
    assert "abc" not in said
    assert "more\n" not in said


def test_own_reports_are_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    report = background.background_report()
    report("connect to https://me:hunter2hunter2@example.com failed")
    end = time.monotonic() + 5
    while not err.getvalue() and time.monotonic() < end:
        time.sleep(0.01)
    assert "example.com" in err.getvalue()
    assert "hunter2" not in err.getvalue()
    assert isinstance(sys.stdout, background.Bounded)
    assert isinstance(sys.stderr, background.Bounded)
