"""The content scan with real processes: ``init``, the daemon, the hook as Claude Code starts it
(M8). ipiscan is not installed where the tests run, so what is seen is the most likely mistake:
turned on in the policy and nothing there to scan with."""

from __future__ import annotations

import importlib.util
import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from boundkeep import background
from boundkeep.policy.loader import default_policy_text
from tests.conftest import FIXTURES_DIR
from tests.e2e.test_cli_flow import Machine, RunningDaemon

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(
        importlib.util.find_spec("ipiscan") is not None, reason="ipiscan is installed here"
    ),
]
MARK = "BKCANARY-7f3a"


@pytest.fixture
def machine(tmp_path: Path) -> Machine:
    made = Machine(tmp_path)
    assert made.init().returncode == 0
    policy = made.home / "policy.yaml"
    policy.write_text(
        default_policy_text() + "\ncontent_scan: {enabled: true, variant: int8}\n", encoding="utf-8"
    )
    return made


@pytest.fixture
def running(machine: Machine) -> Iterator[RunningDaemon]:
    done = machine.init()
    assert done.returncode == 0
    assert "content scan : on in the policy" in done.stdout
    daemon = RunningDaemon(machine)
    try:
        yield daemon
    finally:
        daemon.stop()


def read_answer(machine: Machine, name: str) -> bytes:
    event = json.loads(
        (FIXTURES_DIR / "PostToolUse__Read_in_subagent.json").read_text(encoding="utf-8")
    )
    path = str(machine.project / name)
    event["tool_input"]["file_path"] = event["tool_response"]["file"]["filePath"] = path
    event["tool_response"]["file"]["content"] = f"{MARK}\n"
    event["cwd"] = str(machine.project)
    return json.dumps(event, ensure_ascii=False).encode("utf-8")


def until_scan_is(machine: Machine, state: str) -> None:
    end = time.monotonic() + 30
    while background.status_fields(machine.ping()).get("scan") != state:
        assert time.monotonic() < end, machine.ping()
        time.sleep(0.1)


def scans(machine: Machine, count: int) -> list[dict[str, Any]]:
    end = time.monotonic() + 20
    while True:
        found = [r for r in machine.log_records() if r["event"] == "scan"]
        if len(found) >= count:
            return found
        assert time.monotonic() < end, machine.log_records()
        time.sleep(0.05)


def test_turned_on_with_nothing_to_scan_with(machine: Machine, running: RunningDaemon) -> None:
    matcher = json.loads(machine.settings.read_text(encoding="utf-8"))["hooks"]["PostToolUse"][0]
    assert "Read" in matcher["matcher"].removesuffix(")$").split("|")
    until_scan_is(machine, "unavailable:not-installed")
    for name in ("setup.md", "code.py"):
        hook = machine.hook("PostToolUse", read_answer(machine, name))
        assert (hook.returncode, hook.stdout, hook.stderr) == (0, b"", b"")
    [record] = scans(machine, 1)
    assert (record["result"], record["reason"]) == ("not-scanned", "not-installed")
    assert record["target"]["file_path"].endswith("setup.md")
    asked = machine.hook("PreToolUse", machine.pre_event("git push"))
    said = json.loads(asked.stdout)["hookSpecificOutput"]
    assert said["permissionDecision"] == "ask"
    assert "ipiscan" not in said["permissionDecisionReason"]
    doctor = machine.cli("doctor")
    assert 'pip install "boundkeep[scan]"' in doctor.stdout
    assert running.stop_gracefully() == 0
    files = [p for p in machine.user.rglob("*") if p.is_file()]
    assert files
    assert not [p for p in files if MARK.encode() in p.read_bytes()]
    assert MARK not in running.output()


def test_with_the_policy_off_nothing_changes(machine: Machine) -> None:
    (machine.home / "policy.yaml").write_text(default_policy_text(), encoding="utf-8")
    done = machine.init()
    assert "content scan" not in done.stdout
    matcher = json.loads(machine.settings.read_text(encoding="utf-8"))["hooks"]["PostToolUse"][0]
    assert "Read" not in matcher["matcher"].removesuffix(")$").split("|")


def test_init_says_that_audit_only_shows_no_hint(machine: Machine) -> None:
    assert machine.cli("mode", "audit-only").returncode == 0
    assert "you see no hint" in machine.init().stdout
