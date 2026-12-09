"""Shell commands larger than 32 KiB are denied before they are checked (spec §7, revision 68).

The M1 security review's M-2: rule matching has no work budget, and the normalizer's budget ends in
an ask, so a large enough command could push a deny past the daemon's 2-second deadline and turn it
into an ask. Re-measured for release step R on Windows with the PowerShell tool: 120 to 294 KiB
commands that read .env took 2.5 to 6 seconds to deny. Now such a command is denied at once.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from boundkeep import protocol
from boundkeep.daemon import pipeline
from boundkeep.policy import default_policy_text, parse_policy_text

HOME = "C:\\Users\\bob"
PROJECT = "C:\\proj"
POLICY = parse_policy_text(default_policy_text(), home=HOME)
LIMIT = pipeline.MAX_COMMAND_BYTES


def payload(tool: str, tool_input: dict[str, Any]) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "cwd": PROJECT,
        "project_dir": PROJECT,
        "tool_name": tool,
        "tool_input": tool_input,
    }


def decide(tool: str, tool_input: dict[str, Any], mode: str = "enforce") -> pipeline.Decision:
    return pipeline.decide(
        protocol.EVENT_PRE,
        payload(tool, tool_input),
        mode=mode,
        policy=POLICY,
        policy_error=None,
        platform="windows",
        env={"USERPROFILE": HOME},
        home=HOME,
        scan_disk=False,
    )


def padded(size: int, tail: str = "") -> str:
    """``echo <x...>`` plus ``tail``, exactly ``size`` bytes in UTF-8."""
    head = "echo "
    return head + "x" * (size - len(head) - len(tail.encode("utf-8"))) + tail


def test_the_limit_is_32_kib() -> None:
    assert LIMIT == 32 * 1024


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_one_byte_over_the_limit_is_denied(tool: str) -> None:
    decision = decide(tool, {"command": padded(LIMIT + 1)})
    assert decision.decision == protocol.DECISION_DENY
    assert decision.decided_by == "rule:command-too-large"
    assert decision.reason == (
        "boundkeep (command-too-large): command too large to check "
        f"({LIMIT + 1} > {LIMIT} bytes); use Write for big files"
    )


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_a_command_at_the_limit_is_checked_as_usual(tool: str) -> None:
    decision = decide(tool, {"command": padded(LIMIT)})
    assert decision.decided_by != "rule:command-too-large"


def test_the_size_is_counted_in_utf8_bytes() -> None:
    # 10 923 three-byte characters: under the limit in characters, over it in bytes
    command = "echo " + "守" * ((LIMIT // 3) + 2)
    assert len(command) < LIMIT < len(command.encode("utf-8"))
    assert decide("Bash", {"command": command}).decided_by == "rule:command-too-large"


def test_a_lone_surrogate_does_not_break_the_count() -> None:
    command = padded(LIMIT + 10) + "\ud800"
    assert decide("PowerShell", {"command": command}).decision == protocol.DECISION_DENY


def test_a_large_command_that_reads_a_secret_is_denied_quickly() -> None:
    deep = " ".join("/".join(f"d{n}{'x' * 96}{i:03d}" for i in range(60)) for n in range(20))
    command = f"Get-Content {deep} .env"
    assert len(command) > 100 * 1024
    start = time.perf_counter()
    decision = decide("PowerShell", {"command": command})
    assert time.perf_counter() - start < 0.5
    assert decision.decision == protocol.DECISION_DENY
    assert decision.decided_by == "rule:command-too-large"


def test_audit_only_records_what_enforce_would_do() -> None:
    decision = decide("Bash", {"command": padded(LIMIT + 1)}, mode="audit-only")
    assert decision.decision == protocol.DECISION_NONE
    assert decision.would_be == protocol.DECISION_DENY
    assert decision.would_be_by == "rule:command-too-large"


@pytest.mark.parametrize(
    ("tool", "tool_input"),
    [
        ("Write", {"file_path": f"{PROJECT}\\big.txt", "content": "x" * (LIMIT * 4)}),
        ("Bash", {"command": None}),
        ("Bash", {}),
        ("mcp__srv__run", {"command": "x" * (LIMIT * 2)}),
    ],
)
def test_other_tools_and_odd_inputs_are_not_affected(tool: str, tool_input: dict[str, Any]) -> None:
    assert decide(tool, tool_input).decided_by != "rule:command-too-large"


@pytest.mark.parametrize("name", [["Bash"], {"tool": "Bash"}, 7, None])
def test_a_tool_name_that_is_not_a_string_does_not_break_the_check(name: object) -> None:
    # found by the full suite (test_daemon.py): an unhashable name made the set lookup raise
    decision = pipeline.decide(
        protocol.EVENT_PRE,
        {**payload("Bash", {"command": padded(LIMIT + 1)}), "tool_name": name},
        mode="enforce",
        policy=POLICY,
        policy_error=None,
        platform="windows",
        env={"USERPROFILE": HOME},
        home=HOME,
        scan_disk=False,
    )
    assert decision.decided_by != "rule:command-too-large"


def test_a_normal_command_still_gets_its_rule() -> None:
    decision = decide("PowerShell", {"command": "Get-Content .env"})
    assert decision.decision == protocol.DECISION_DENY
    assert decision.decided_by != "rule:command-too-large"
