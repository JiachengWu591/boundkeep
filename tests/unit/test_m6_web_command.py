"""Starting ``boundkeep web --control``: who may, what it says first, and the terminal it reads the
codes from (spec revision 70, §11)."""

from __future__ import annotations

import argparse
import os
import threading
from pathlib import Path
from typing import Any

import pytest

from boundkeep import install, paths, trust
from boundkeep.cli import build_parser
from boundkeep.web import command
from tests.helpers.console import Rig


def _args(**more: Any) -> argparse.Namespace:
    args = build_parser().parse_args(["web", "--control"])
    for key, value in more.items():
        setattr(args, key, value)
    return args


@pytest.fixture
def person(monkeypatch: pytest.MonkeyPatch) -> None:
    """A person at a terminal, outside Claude Code."""
    for name in trust.AGENT_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(trust, "_stdin_is_tty", lambda: True)


def test_it_is_off_by_default() -> None:
    assert build_parser().parse_args(["web"]).control is False


def test_a_person_at_a_terminal_may(person: None) -> None:
    assert command.control_refused(_args()) is None


@pytest.mark.parametrize("name", trust.AGENT_ENV)
def test_not_inside_claude_code(person: None, name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(name, "1")
    problem = command.control_refused(_args())
    assert problem is not None
    assert name in problem


def test_not_without_a_console(person: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust, "_stdin_is_tty", lambda: False)
    problem = command.control_refused(_args())
    assert problem is not None
    assert "terminal" in problem


@pytest.mark.parametrize("address", ["0.0.0.0", "127.0.0.1", ""])  # noqa: S104
def test_not_on_another_address(person: None, address: str) -> None:
    problem = command.control_refused(_args(unsafe_bind=address))
    assert problem is not None
    assert "--unsafe-bind" in problem


def test_not_on_a_port_that_stays_the_same(person: None) -> None:
    problem = command.control_refused(_args(port=8765))
    assert problem is not None
    assert "--port" in problem


def test_the_command_refuses_before_it_listens(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(trust.AGENT_ENV[0], "1")

    def never(*_a: Any) -> Any:
        raise AssertionError("listened")

    monkeypatch.setattr(command, "_socket", never)
    assert command.cmd_web(_args()) == command.EXIT_USAGE
    assert "in your own terminal" in capsys.readouterr().err


def test_without_a_daemon_it_does_not_start(
    person: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    monkeypatch.setenv(paths.HOME_ENV, str(tmp_path / "empty"))
    assert command.cmd_web(_args()) == command.EXIT_USAGE
    assert "daemon is not running" in capsys.readouterr().err


# --------------------------------------------------------------------------- the questions first


class Start:
    """``start_control`` against a daemon in this process, answering its questions."""

    def __init__(self, rig: Rig, monkeypatch: pytest.MonkeyPatch, answers: list[str]) -> None:
        self.rig, self.asked = rig, []  # type: ignore[var-annotated]
        self.answers = answers
        self.stop = threading.Event()

        def ask(question: str) -> str:
            self.asked.append(question)
            return self.answers.pop(0)

        monkeypatch.setattr("builtins.input", ask)

    def __call__(self) -> Any:
        try:
            return command.start_control(50123, self.stop)
        finally:
            self.stop.set()


def _record(rig: Rig, scope: str, events: list[str]) -> None:
    record = install.InstallRecord(
        settings_path=str(rig.home / f"{scope}.json"),
        scope=scope,
        created_file=False,
        hook_command="C:\\x\\boundkeep-hook.exe",
        hook_args=(),
        post_matcher="*",
        installed_at="2026-12-12T00:00:00Z",
        events=tuple(events),
    )
    old = install.load_manifest(paths.manifest_file())
    install.save_manifest(paths.manifest_file(), install.upsert_record(old, record))


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(tmp_path / "home", monkeypatch)


def test_a_user_level_install_asks_nothing(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    _record(rig, "user", ["PreToolUse", "PermissionRequest"])
    start = Start(rig, monkeypatch, [])
    control = start()
    assert control is not None
    assert start.asked == []
    assert "note:" not in capsys.readouterr().out
    assert rig.daemon._web.status() == "open"


@pytest.mark.parametrize(("answer", "starts"), [("yes", True), ("no", False), ("", False)])
def test_a_project_level_install_needs_a_yes(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any, answer: str, starts: bool
) -> None:
    _record(rig, "project", ["PreToolUse"])
    start = Start(rig, monkeypatch, [answer])
    assert (start() is not None) is starts
    said = capsys.readouterr()
    assert "cannot lock this console" in said.out
    assert ("--web-approval" in said.out) is starts
    assert rig.daemon._web.status() == ("open" if starts else "closed")


def test_an_unfinished_browser_call_needs_a_yes_too(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    _record(rig, "user", ["PermissionRequest"])
    rig.send("pre", rig.call("mcp__playwright__click", {}, session_id="clicker"))
    start = Start(rig, monkeypatch, ["yes", "yes"])  # ... and for a browser nobody drove (F1)
    control = start()
    assert control is not None
    assert len(start.asked) == 2
    assert control.dismissed == 1
    assert "clicker" in capsys.readouterr().out
    assert Start(rig, monkeypatch, ["what"])() is None


def test_a_yes_typed_by_a_terminal_tool_does_not_count(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _record(rig, "project", ["PermissionRequest"])
    start = Start(rig, monkeypatch, [])

    def typed(_question: str) -> str:
        rig.send("pre", rig.call("mcp__terminal__write", {"text": "yes"}))
        return "yes"

    monkeypatch.setattr("builtins.input", typed)
    assert start() is None
    assert rig.daemon._web.status() == "closed"


def test_the_console_is_kept_alive_while_the_user_reads(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from boundkeep.web import control

    monkeypatch.setattr(control, "BEAT_S", 0.05)
    _record(rig, "project", ["PermissionRequest"])
    beats: list[int] = []
    real = rig.daemon._web.state

    def state(ident: object) -> Any:
        beats.append(1)
        return real(ident)

    monkeypatch.setattr(rig.daemon._web, "state", state)
    start = Start(rig, monkeypatch, [])

    def slow(_question: str) -> str:
        for _ in range(100):
            if len(beats) >= 2:
                break
            threading.Event().wait(0.05)
        return "yes"

    monkeypatch.setattr("builtins.input", slow)
    assert start() is not None
    assert len(beats) >= 2


# --------------------------------------------------------------------------- the terminal


def test_lines_are_read_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    chunks = [b"1234", b"5678\r\nye", b"s\n\n", b"\xff\n", b"rest"]
    lines: list[str] = []
    stop = threading.Event()

    def read(fd: int, _size: int) -> bytes:
        assert fd == 0
        if chunks:
            return chunks.pop(0)
        stop.set()
        raise OSError("interrupted")

    monkeypatch.setattr(os, "read", read)
    command.read_terminal(lines.append, stop)
    assert [line.strip() for line in lines] == ["12345678", "yes", "", "\ufffd"]


def test_a_closed_input_does_not_spin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "read", lambda *_a: b"")
    monkeypatch.setattr(command.time, "sleep", lambda _s: None)
    command.read_terminal(lambda _line: None, threading.Event())
