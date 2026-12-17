"""``boundkeep log`` in audit-only mode says what enforce would have answered (spec revision 74)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from boundkeep import cli
from boundkeep.logstore import AuditLog

SHELL = {"event": "pre", "tool_name": "PowerShell"}


def _write(home: Path, *records: dict[str, object]) -> None:
    log = AuditLog(str(home / "logs" / "audit.jsonl"))
    for record in records:
        assert log.append({"ts": "2026-12-17T08:00:00.000Z", **record})


def _log(capsys: pytest.CaptureFixture[str], *options: str) -> list[str]:
    capsys.readouterr()
    assert cli.main(["log", *options]) == 0
    return capsys.readouterr().out.splitlines()


@pytest.mark.parametrize("would", ["ask", "deny", "allow"])
def test_a_call_enforce_would_have_decided_says_so(would: str) -> None:
    record: dict[str, object] = {"decision": "none", "mode": "audit-only", "would_be": would}
    assert cli._shown_decision(record) == f"would {would}"


def test_a_call_enforce_would_have_left_alone_stays_none() -> None:
    assert cli._shown_decision({"decision": "none", "mode": "audit-only"}) == "none"


def test_an_ask_the_user_really_got_is_not_called_a_would_be() -> None:
    # the daemon gave up on the review: it asks in audit-only mode too
    record: dict[str, object] = {"decision": "ask", "mode": "audit-only", "decided_by": "timeout"}
    assert cli._shown_decision(record) == "ask"
    assert cli._shown_decision({**record, "would_be": "deny"}) == "ask"


def test_enforce_and_daemon_records_are_shown_as_before() -> None:
    assert cli._shown_decision({"decision": "deny", "mode": "enforce"}) == "deny"
    assert cli._shown_decision({"event": "daemon", "action": "start"}) == "start"
    assert cli._shown_decision({}) == ""


@pytest.mark.parametrize("value", [None, "", 3, ["deny"], {"a": 1}])
def test_a_would_be_that_is_not_text_is_ignored(value: object) -> None:
    assert cli._shown_decision({"decision": "none", "would_be": value}) == "none"


def test_the_log_command_prints_it_and_the_columns_line_up(
    boundkeep_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(
        boundkeep_home,
        {**SHELL, "decision": "none", "would_be": "deny", "rules": ["r"], "command": "AAA"},
        {**SHELL, "decision": "none", "would_be": "ask", "command": "BBB"},
        {**SHELL, "decision": "none", "command": "CCC"},
        {**SHELL, "decision": "none", "would_be": "allow", "command": "DDD"},
        {**SHELL, "decision": "deny", "command": "EEE"},
    )
    lines = _log(capsys)
    shown = [line.split("PowerShell")[0].split("pre", 1)[1].strip() for line in lines]
    assert shown == ["would deny", "would ask", "none", "would allow", "deny"]
    assert len({line.index("PowerShell") for line in lines}) == 1
    assert lines[0].endswith("[r] AAA")


def test_output_without_a_would_be_is_unchanged(
    boundkeep_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(boundkeep_home, {**SHELL, "decision": "deny", "command": "AAA"})
    assert _log(capsys) == ["2026-12-17T08:00:00.000  pre    deny  PowerShell   AAA"]


def test_json_still_prints_the_record_itself(
    boundkeep_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(boundkeep_home, {**SHELL, "decision": "none", "would_be": "deny", "command": "AAA"})
    (record,) = (json.loads(line) for line in _log(capsys, "--json"))
    assert (record["decision"], record["would_be"]) == ("none", "deny")


def test_control_characters_in_a_would_be_never_reach_the_terminal(
    boundkeep_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(boundkeep_home, {**SHELL, "decision": "none", "would_be": "deny\x1b[2J\u202e"})
    (line,) = _log(capsys)
    assert "would deny" in line
    assert "\x1b" not in line
    assert "\u202e" not in line
