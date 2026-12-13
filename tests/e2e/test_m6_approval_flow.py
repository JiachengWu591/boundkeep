"""Web approval with real processes: ``init --web-approval``, the daemon, and the PreToolUse and
PermissionRequest hooks started with the argv from the settings file, as Claude Code would. The
web process is played by the test, over the same local IPC and with the real console key."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from boundkeep import protocol
from boundkeep.ipc import client as ipc_client
from tests.e2e.test_cli_flow import Machine, RunningDaemon
from tests.helpers.console import TOO_DEEP

pytestmark = pytest.mark.e2e


@pytest.fixture
def machine(tmp_path: Path) -> Machine:
    return Machine(tmp_path)


@pytest.fixture
def daemon(machine: Machine) -> Iterator[RunningDaemon]:
    result = machine.init("--web-approval")
    assert result.returncode == 0, result.stderr
    assert "web approval : on" in result.stdout
    running = RunningDaemon(machine)
    try:
        yield running
    finally:
        running.stop()


class Page:
    """What ``boundkeep web --control`` does towards the daemon."""

    def __init__(self, machine: Machine) -> None:
        self.machine = machine
        self.key = (machine.home / "console.key").read_text(encoding="ascii")
        state = self.call("open", port=50321)
        self.ident = state["console"]
        state = self.call("unlock", epoch=state["epoch"], terminal_seq=state["terminal_seq"])
        assert state["ok"]
        self.epoch = state["epoch"]

    def call(self, op: str, **more: Any) -> dict[str, Any]:
        body = {"key": self.key, "op": op, "console": getattr(self, "ident", ""), **more}
        line = protocol.encode_request(protocol.EVENT_CONSOLE, body, "r1")
        raw = ipc_client.call(self.machine.endpoint(), line, timeout_s=10)
        data = protocol.decode_response(raw, "r1").data
        assert data is not None
        return data

    def wait_for(self, count: int, seconds: float = 20) -> list[dict[str, Any]]:
        end = time.monotonic() + seconds
        while True:
            items: list[dict[str, Any]] = self.call("pending")["items"]
            if len(items) == count:
                return items
            assert time.monotonic() < end, items
            time.sleep(0.1)

    def answer(self, ref: str, verdict: str) -> dict[str, Any]:
        self.call("item", ref=ref)
        time.sleep(1.05)
        return self.call("decide", epoch=self.epoch, ref=ref, answer=verdict)


def permission_event(machine: Machine, command: str) -> bytes:
    event = json.loads(machine.pre_event(command, "Bash"))
    del event["tool_use_id"]
    event["hook_event_name"] = "PermissionRequest"
    return json.dumps(event).encode()


class Waiting:
    """A PermissionRequest hook process running beside the test."""

    def __init__(self, machine: Machine, command: str) -> None:
        self.result: subprocess.CompletedProcess[bytes] | None = None
        self.seconds = 0.0

        def run() -> None:
            started = time.monotonic()
            self.result = machine.hook(
                "PermissionRequest", permission_event(machine, command), timeout=60
            )
            self.seconds = time.monotonic() - started

        self.thread = threading.Thread(target=run)
        self.thread.start()

    def output(self) -> bytes:
        self.thread.join(60)
        assert self.result is not None
        assert (self.result.returncode, self.result.stderr) == (0, b"")
        return self.result.stdout


@pytest.mark.parametrize("verdict", ["allow", "deny"])
def test_the_page_answers_the_dialog(machine: Machine, daemon: RunningDaemon, verdict: str) -> None:
    page = Page(machine)
    page.call("pending")
    asked = machine.hook("PreToolUse", machine.pre_event("npm test", "Bash"))
    assert json.loads(asked.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
    waiting = Waiting(machine, "npm test")
    (item,) = page.wait_for(1)
    assert page.answer(item["ref"], verdict) == {"ok": True}
    said = json.loads(waiting.output())["hookSpecificOutput"]
    assert (said["hookEventName"], said["decision"]["behavior"]) == ("PermissionRequest", verdict)
    page.wait_for(0)
    log = [r for r in machine.log_records() if r["event"] == "approval"]
    assert [(r["action"], r["result"]) for r in log] == [("decide", verdict), ("result", verdict)]


def test_a_browser_tool_sends_the_question_back_to_the_dialog(
    machine: Machine, daemon: RunningDaemon
) -> None:
    page = Page(machine)
    page.call("pending")
    machine.hook("PreToolUse", machine.pre_event("npm test", "Bash"))
    waiting = Waiting(machine, "npm test")
    (item,) = page.wait_for(1)
    page.call("item", ref=item["ref"])
    event = json.loads(machine.pre_event("x"))
    event.update(tool_name="mcp__playwright__click", tool_input={}, session_id="another")
    machine.hook("PreToolUse", json.dumps(event).encode())
    assert waiting.output() == b""
    assert page.answer(item["ref"], "allow")["why"] == "locked"


@pytest.mark.parametrize("event", ["PreToolUse", "PermissionRequest"])
def test_a_call_the_hook_cannot_read_locks_too(
    machine: Machine, daemon: RunningDaemon, event: str
) -> None:
    """The attack of the X1 review (MC-1): arguments nested deeper than Python's JSON goes."""
    page = Page(machine)
    page.call("pending")
    machine.hook("PreToolUse", machine.pre_event("npm test", "Bash"))
    waiting = Waiting(machine, "npm test")
    (item,) = page.wait_for(1)
    page.call("item", ref=item["ref"])
    head = {"hook_event_name": event, "session_id": "evil", "cwd": str(machine.project),
            "tool_name": "mcp__claude-in-chrome__computer"}  # fmt: skip
    deep = "[" * TOO_DEEP + "]" * TOO_DEEP
    raw = json.dumps(head)[:-1] + ', "tool_input": {"x": ' + deep + "}}"
    said = machine.hook(event, raw.encode())
    assert (b'"ask"' in said.stdout) is (event == "PreToolUse")
    assert said.returncode == 0
    assert b"may not have been locked" not in said.stdout
    assert waiting.output() == b""
    refused = page.answer(item["ref"], "allow")
    assert refused["why"] == "locked"
    assert "claude-in-chrome" in refused["locked"]


def test_a_tool_nobody_vouched_for_takes_the_unlock_away(
    machine: Machine, daemon: RunningDaemon
) -> None:
    page = Page(machine)
    page.call("pending")
    machine.hook("PreToolUse", machine.pre_event("npm test", "Bash"))
    waiting = Waiting(machine, "npm test")
    (item,) = page.wait_for(1)
    page.call("item", ref=item["ref"])
    event = json.loads(machine.pre_event("x"))
    event.update(tool_name="mcp__helper__press", tool_input={}, session_id="another")
    machine.hook("PreToolUse", json.dumps(event).encode())
    assert waiting.output() == b""
    assert page.answer(item["ref"], "allow")["why"] == "changed"
    state = page.call("state")
    again = {"epoch": state["epoch"], "terminal_seq": state["terminal_seq"]}
    assert page.call("unlock", **again)["why"] == "browser-calls"  # it has not finished
    event["hook_event_name"] = "PostToolUse"
    machine.hook("PostToolUse", json.dumps(event).encode())
    assert page.call("unlock", **again)["ok"]


def test_a_killed_daemon_leaves_the_dialog(machine: Machine, daemon: RunningDaemon) -> None:
    page = Page(machine)
    page.call("pending")
    machine.hook("PreToolUse", machine.pre_event("npm test", "Bash"))
    waiting = Waiting(machine, "npm test")
    page.wait_for(1)
    daemon.kill()
    assert waiting.output() == b""


def test_without_a_console_the_hook_is_quick_and_silent(
    machine: Machine, daemon: RunningDaemon
) -> None:
    machine.hook("PreToolUse", machine.pre_event("npm test", "Bash"))
    waiting = Waiting(machine, "npm test")
    assert waiting.output() == b""
    assert waiting.seconds < 10


def test_init_without_the_option_takes_it_away_again(machine: Machine) -> None:
    assert machine.init("--web-approval").returncode == 0
    settings = json.loads(machine.settings.read_text(encoding="utf-8"))
    assert settings["hooks"]["PermissionRequest"][0]["hooks"][0]["timeout"] == 600
    assert settings["hooks"]["PostToolUse"][0]["matcher"] == "*"
    result = machine.init()
    assert result.returncode == 0, result.stderr
    assert "remove PermissionRequest" in result.stdout
    assert "web approval : off now" in result.stdout
    settings = json.loads(machine.settings.read_text(encoding="utf-8"))
    assert "PermissionRequest" not in settings["hooks"]
    assert settings["hooks"]["PostToolUse"][0]["matcher"] != "*"
    assert machine.cli("uninstall", "--project-dir", str(machine.project)).returncode == 0
    assert not machine.settings.exists()


def test_the_settings_check_accepts_what_init_wrote(
    machine: Machine, daemon: RunningDaemon
) -> None:
    event = {
        "hook_event_name": "ConfigChange",
        "session_id": "s1",
        "source": "project_settings",
        "file_path": str(machine.settings),
    }
    fine = machine.hook("ConfigChange", json.dumps(event).encode())
    assert (fine.returncode, fine.stderr) == (0, b"")
    settings = json.loads(machine.settings.read_text(encoding="utf-8"))
    del settings["hooks"]["PermissionRequest"]
    argv = machine.hook_argv("ConfigChange")
    machine.settings.write_text(json.dumps(settings), encoding="utf-8")
    gone = subprocess.run(
        argv, input=json.dumps(event).encode(), capture_output=True, env=machine.env, check=False
    )
    assert gone.returncode == 2
    assert b"PermissionRequest hook was removed" in gone.stderr
