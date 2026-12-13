"""The audit record's ``target`` (spec revision 65, §11): what a non-shell tool acts on.

Only the listed keys of the tool input, each cut to 512 characters before the audit log redacts
it (``logstore.shortened`` keeps a secret that the cut splits recognisable); never written
content, old/new strings, prompts or MCP arguments; nothing when the command itself is withheld.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from boundkeep import cli, protocol
from boundkeep.daemon import pipeline
from boundkeep.daemon.server import TARGET_CHARS, build_record
from boundkeep.logstore import AuditLog, shortened

SECRET = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"  # key-shaped, made up


def _record(
    tool: str, tool_input: Any, *, event: str = "pre", include: bool = True
) -> dict[str, Any]:
    payload = {"tool_name": tool, "tool_input": tool_input, "session_id": "s"}
    return build_record(
        protocol.Request("r1", event, payload),
        pipeline.Decision("none", "", "no-rule"),
        mode="enforce",
        latency_ms=1.0,
        include_command=include,
    )


@pytest.mark.parametrize(
    ("tool", "tool_input", "target"),
    [
        ("Read", {"file_path": "C:/p/a.py", "limit": 5}, {"file_path": "C:/p/a.py"}),
        ("Write", {"file_path": "/p/a.py", "content": "BODY"}, {"file_path": "/p/a.py"}),
        ("Edit", {"file_path": "a.py", "old_string": "OLD", "new_string": "NEW"},
         {"file_path": "a.py"}),
        ("MultiEdit", {"file_path": "a.py", "edits": [{"old_string": "OLD"}]},
         {"file_path": "a.py"}),
        ("NotebookEdit", {"notebook_path": "n.ipynb", "new_source": "SRC"},
         {"notebook_path": "n.ipynb"}),
        ("Glob", {"pattern": "**/*.py", "path": "src"}, {"pattern": "**/*.py", "path": "src"}),
        ("Grep", {"pattern": "TODO", "path": ".", "glob": "*.md", "-n": True},
         {"pattern": "TODO", "path": ".", "glob": "*.md"}),
        ("WebFetch", {"url": "https://example.invalid/x", "prompt": "PROMPT"},
         {"url": "https://example.invalid/x"}),
        ("WebSearch", {"query": "boundkeep hooks"}, {"query": "boundkeep hooks"}),
    ],
)  # fmt: skip
def test_a_non_shell_tool_records_only_what_it_acts_on(
    tool: str, tool_input: dict[str, Any], target: dict[str, str]
) -> None:
    record = _record(tool, tool_input)
    assert record["target"] == target
    text = json.dumps(record)
    for withheld in ("BODY", "OLD", "NEW", "SRC", "PROMPT"):
        assert withheld not in text


@pytest.mark.parametrize(
    ("tool", "tool_input"),
    [
        ("mcp__srv__run", {"path": "/x", "command": "rm -rf /"}),  # MCP arguments: never
        ("Agent", {"prompt": "do it", "description": "d"}),
        ("TodoWrite", {"todos": []}),
        ("Read", {"file_path": ""}),  # nothing to show
        ("Read", {"file_path": 42}),  # not text
        ("Read", "not a mapping"),
    ],
)
def test_no_target_for_other_tools_or_odd_input(tool: str, tool_input: Any) -> None:
    assert "target" not in _record(tool, tool_input)


def test_a_shell_command_keeps_its_command_and_gets_no_target() -> None:
    record = _record("Bash", {"command": "ls", "file_path": "x"})
    assert record["command"] == "ls"
    assert "target" not in record


def test_post_events_carry_it_and_others_do_not() -> None:
    assert _record("Read", {"file_path": "a"}, event="post")["target"] == {"file_path": "a"}
    assert "target" not in _record("Read", {"file_path": "a"}, event="prompt")


def test_a_review_that_never_finished_withholds_the_target_too() -> None:
    assert "target" not in _record("Read", {"file_path": "a"}, include=False)


def test_shortened_leaves_short_text_and_marks_a_cut() -> None:
    assert shortened("abc", str, redact_chars=5, keep_chars=5) == "abc"
    assert shortened("y" * 10, str, redact_chars=4, keep_chars=9) == "yyyy...[truncated 6 chars]"
    for limits in ({"redact_chars": 0, "keep_chars": 1}, {"redact_chars": 1, "keep_chars": 0}):
        with pytest.raises(ValueError, match="at least 1"):
            shortened("x", str, **limits)


def _written(tmp_path: Path, record: dict[str, Any]) -> dict[str, Any]:
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    assert log.append(record)
    (written,) = log.tail(1)
    return written


def test_a_long_target_is_cut_with_a_note(tmp_path: Path) -> None:
    written = _written(tmp_path, _record("WebSearch", {"query": "q" * 2000}))
    query = written["target"]["query"]
    assert query.startswith("q" * TARGET_CHARS)
    assert query.endswith(f"...[truncated {2000 - TARGET_CHARS} chars]")
    assert "X" * 10 not in query  # the pad is gone


def _url_with_key(offset: int) -> str:
    """A URL whose key starts ``offset`` characters before the 512-character cut."""
    head = "https://example.invalid/?a="
    url = head + "a" * (TARGET_CHARS - len(head) - 5 - offset) + "&key=" + SECRET + "&z=1"
    assert url.index(SECRET) == TARGET_CHARS - offset
    return url


def test_the_key_in_such_a_url_is_redacted_when_nothing_is_cut(tmp_path: Path) -> None:
    url = _url_with_key(10)[TARGET_CHARS - 200 :]  # the same text, short enough not to be cut
    written = _written(tmp_path, _record("WebFetch", {"url": url}))
    assert SECRET[:8] not in json.dumps(written)


@pytest.mark.parametrize("offset", [0, 4, 10, len(SECRET) - 1])
def test_a_secret_split_by_the_cut_does_not_survive(tmp_path: Path, offset: int) -> None:
    written = _written(tmp_path, _record("WebFetch", {"url": _url_with_key(offset)}))
    shown = written["target"]["url"]
    assert SECRET not in json.dumps(written)
    if offset >= 4:  # what of the key falls before the cut must not be left
        assert SECRET[:offset] not in shown, shown[-80:]


def test_a_whole_secret_in_a_target_is_redacted(tmp_path: Path) -> None:
    written = _written(tmp_path, _record("Grep", {"pattern": f"token={SECRET}", "path": "."}))
    assert SECRET not in json.dumps(written)


def test_the_text_log_shows_the_target(capsys: pytest.CaptureFixture[str]) -> None:
    line = cli._summary(
        {"tool_name": "Read", "target": {"file_path": "C:/p/a.py"}, "rules": ["r1"]}
    )
    assert line == "[r1] file_path=C:/p/a.py"
    assert cli._summary({"command": "ls", "target": {"x": "y"}}) == "ls"
    assert cli._summary({"reason": "why"}) == "why"
