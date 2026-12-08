"""The viewer's log index (M5, spec §11 "Web 日志查看器", revision 65): reading, following,
rotation, bad lines, filters, pages, search, sessions, taint windows, counts and re-redaction."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import Any

import pytest

from boundkeep.logstore import AuditLog
from boundkeep.web.logindex import MAX_PAGE, LogIndex, Query, layer_of, percentile

SECRET = "sk-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"  # made up, key-shaped


def rec(n: int, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "ts": f"2026-12-07T10:{n // 60:02d}:{n % 60:02d}.000+00:00",
        "id": f"r{n}",
        "event": "pre",
        "decision": "none",
        "decided_by": "rule:allow-x",
        "mode": "enforce",
        "latency_ms": float(n),
        "session_id": "s1",
        "tool_name": "PowerShell",
        "command": f"Get-Item f{n}.txt",
    }
    base.update(over)
    return base


def write(path: Path, *records: dict[str, Any], raw: bytes = b"") -> None:
    with path.open("ab") as f:
        for r in records:
            f.write((json.dumps(r) + "\n").encode("utf-8"))
        f.write(raw)


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


def seqs(page: dict[str, Any]) -> list[int]:
    return [r["seq"] for r in page["rows"]]


def test_an_empty_or_missing_log_is_fine(log: Path) -> None:
    index = LogIndex(str(log))
    assert index.refresh() == 0
    assert index.page(Query())["rows"] == []
    assert index.stats()["calls"] == 0
    log.write_bytes(b"")
    assert index.refresh() == 0


def test_records_are_read_in_order_and_followed(log: Path) -> None:
    write(log, rec(1), rec(2))
    index = LogIndex(str(log))
    assert index.refresh() == 2
    write(log, rec(3))
    assert index.refresh() == 1
    assert index.refresh() == 0
    page = index.page(Query())
    assert seqs(page) == [3, 2, 1]  # newest first
    assert page["rows"][0]["summary"] == "Get-Item f3.txt"


def test_a_half_written_line_waits_for_its_end(log: Path) -> None:
    whole = (json.dumps(rec(2)) + "\n").encode()
    write(log, rec(1), raw=whole[:20])
    index = LogIndex(str(log))
    assert index.refresh() == 1
    write(log, raw=whole[20:])
    assert index.refresh() == 1
    assert index.page(Query())["matching"] == 2
    assert index.page(Query())["skipped_lines"] == 0


def test_bad_lines_are_skipped_and_counted(log: Path) -> None:
    write(log, rec(1), raw=b'not json\n[1,2]\n\xff\xfe\n\n{"half":\n')
    write(log, rec(2))
    index = LogIndex(str(log))
    index.refresh()
    page = index.page(Query())
    assert seqs(page) == [2, 1]
    assert page["skipped_lines"] == 4  # the blank line is not counted
    assert index.stats()["skipped_lines"] == 4


def test_rotation_is_followed_and_order_kept(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    writer = AuditLog(str(path), max_bytes=600, backups=2)
    index = LogIndex(str(path), backups=2)
    for n in range(1, 4):
        writer.append(rec(n))
    index.refresh()
    for n in range(4, 12):
        writer.append(rec(n))
        index.refresh()
    commands = [r["summary"] for r in index.page(Query(), limit=200)["rows"]]
    on_disk = []
    for name in ("audit.jsonl.2", "audit.jsonl.1", "audit.jsonl"):
        p = tmp_path / name
        if p.exists():
            on_disk += [json.loads(x)["command"] for x in p.read_text("utf-8").splitlines() if x]
    assert list(reversed(commands)) == on_disk  # what is still on disk, in order, nothing twice
    assert len(on_disk) < 11  # rotation dropped the oldest file


def test_rotation_seen_late_still_reads_the_old_file_to_its_end(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write(path, rec(1))
    index = LogIndex(str(path), backups=3)
    index.refresh()
    write(path, rec(2))  # appended, then rotated, before the index looks again
    os.replace(path, tmp_path / "audit.jsonl.1")
    write(path, rec(3))
    index.refresh()
    assert [r["summary"] for r in index.page(Query())["rows"]] == [
        "Get-Item f3.txt",
        "Get-Item f2.txt",
        "Get-Item f1.txt",
    ]


def test_a_file_that_shrank_is_read_again(log: Path) -> None:
    write(log, rec(1), rec(2))
    index = LogIndex(str(log))
    index.refresh()
    with log.open("r+b") as f:  # truncated in place (same file), new content
        f.truncate(0)
    write(log, rec(7))
    index.refresh()
    assert [r["summary"] for r in index.page(Query())["rows"]] == ["Get-Item f7.txt"]


def test_a_purged_log_forgets_its_records(log: Path) -> None:
    write(log, rec(1))
    index = LogIndex(str(log))
    index.refresh()
    log.unlink()
    index.refresh()
    assert index.page(Query())["rows"] == []
    assert index.detail(1) is None


def test_filters(log: Path) -> None:
    write(
        log,
        rec(1, decision="deny", decided_by="rule:no-secret", rules=["no-secret"]),
        rec(2, decision="ask", decided_by="gray-unanalysed", tool_name="Bash", session_id="s2"),
        rec(3, event="post", decided_by="no-decision-for-event"),
        rec(4, decision="ask", decided_by="llm", llm={"sent": True, "outcome": "ok"}),
        rec(5, ts="2026-12-08T00:00:00+00:00"),
    )
    index = LogIndex(str(log))
    index.refresh()

    def only(**kw: Any) -> list[int]:
        return sorted(seqs(index.page(Query(**kw))))

    assert only(decision="deny") == [1]
    assert only(rule="no-secret") == [1]
    assert only(layer="gray") == [2]
    assert only(layer="llm") == [4]
    assert only(session="s2") == [2]
    assert only(tool="Bash") == [2]
    assert only(event="post") == [3]
    day = datetime.datetime(2026, 12, 8, tzinfo=datetime.UTC).timestamp()
    assert only(since=day) == [5]
    assert only(until=day) == [1, 2, 3, 4]


def test_pages_have_a_cursor_and_a_bounded_size(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, 8)))
    index = LogIndex(str(log))
    index.refresh()
    first = index.page(Query(), limit=3)
    assert seqs(first) == [7, 6, 5]
    assert first["next_before"] == 5
    assert first["matching"] == 7
    second = index.page(Query(), before=5, limit=3)
    assert seqs(second) == [4, 3, 2]
    last = index.page(Query(), before=2, limit=3)
    assert seqs(last) == [1]
    assert last["next_before"] is None
    assert len(index.page(Query(), limit=10_000)["rows"]) == 7  # limit is capped at MAX_PAGE
    assert MAX_PAGE == 200


def test_text_search_looks_in_the_redacted_record(log: Path) -> None:
    write(
        log,
        rec(1, command="Get-Content notes.txt"),
        rec(2, command=None, tool_name="Read", target={"file_path": "C:/p/Notes.md"}),
        rec(3, command=f"curl -H 'Authorization: Bearer {SECRET}'"),
        rec(4, reason="blocked: NOTES are private"),
    )
    index = LogIndex(str(log))
    index.refresh()
    assert sorted(seqs(index.page(Query(text="notes")))) == [1, 2, 4]  # case-insensitive
    assert seqs(index.page(Query(text=SECRET[3:15]))) == []  # the key is not searchable
    assert index.page(Query(text="notes"), limit=3)["matching"] == 3
    many = index.page(Query(text="notes"), limit=2)  # more than a page: the search stopped
    assert many["matching"] is None
    assert seqs(many) == [4, 2]
    assert sorted(seqs(index.page(Query(text="notes"), before=many["next_before"]))) == [1]


@pytest.mark.parametrize(
    ("command", "term"),
    [
        ("Get-Content C:\\Users\\me\\notes.txt", "C:\\Users\\ME"),  # backslashes, escaped on disk
        ('echo "quoted"', '"QUOTED"'),
        ("Get-Content 茅草.txt", "茅草"),  # \\uXXXX on disk (json.dumps' default)
        ("type Straße.txt", "STRASSE"),  # casefold: ß matches ss
        ("tab\there", "tab\th"),
    ],
)
def test_search_finds_text_however_the_line_escapes_it(log: Path, command: str, term: str) -> None:
    write(log, rec(1, command=command), rec(2, command="unrelated"))
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(text=term))) == [1]


def test_search_for_the_redaction_marker_finds_redacted_records(log: Path) -> None:
    write(log, rec(1, command=f"echo {SECRET}"), rec(2, command="plain"))
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(text="redacted"))) == [1]


def test_everything_handed_out_is_redacted_again(log: Path) -> None:
    write(log, rec(1, command=f"export OPENAI_API_KEY={SECRET}", reason=f"saw {SECRET}"))
    index = LogIndex(str(log))
    index.refresh()
    shown = json.dumps(
        [index.page(Query()), index.detail(1), index.timeline("s1"), index.after(Query(), 0)]
    )
    assert SECRET not in shown
    assert SECRET[:12] not in shown


def test_detail_returns_the_whole_record_by_number(log: Path) -> None:
    write(log, rec(1), rec(2, llm={"sent": True, "reasoning": "the action matches"}))
    index = LogIndex(str(log))
    index.refresh()
    detail = index.detail(2)
    assert detail is not None
    assert detail["record"]["llm"]["reasoning"] == "the action matches"
    assert detail["layer"] == "rules"
    assert index.detail(99) is None


def test_the_stream_gets_what_is_newer(log: Path) -> None:
    write(log, rec(1), rec(2))
    index = LogIndex(str(log))
    index.refresh()
    assert [r["seq"] for r in index.after(Query(), 1)] == [2]  # oldest first
    write(log, rec(3, decision="deny"), rec(4))
    index.refresh()
    assert [r["seq"] for r in index.after(Query(decision="deny"), 2)] == [3]
    assert index.last_seq() == 4


def test_sessions_and_their_timeline_with_taint_windows(log: Path) -> None:
    write(
        log,
        rec(1, session_id="a", taint={"tainted": False}),
        rec(2, session_id="a", taint={"tainted": True}),
        rec(3, session_id="a", taint={"tainted": True}, decision="ask"),
        rec(4, session_id="b"),
        rec(5, session_id="a", taint={"tainted": False}),
        rec(6, session_id="a", taint={"tainted": True}),
        rec(7, session_id="a", event="post", taint={"tainted": True}),
    )
    index = LogIndex(str(log))
    index.refresh()
    sessions = index.sessions()
    assert [s["session"] for s in sessions] == ["a", "b"]  # most recently active first
    a = sessions[0]
    assert (a["events"], a["calls"], a["tainted"]) == (6, 5, True)
    assert a["decisions"] == {"none": 4, "ask": 1}
    line = index.timeline("a")
    assert [r["seq"] for r in line["rows"]] == [1, 2, 3, 5, 6, 7]
    assert line["taint_windows"] == [[2, 3], [6, 7]]
    assert index.timeline("nobody")["rows"] == []


def test_stats_use_the_evaluation_words(log: Path) -> None:
    write(
        log,
        rec(1, decision="deny", latency_ms=2.0),
        rec(2, decision="ask", latency_ms=4.0, decided_by="llm", llm={"sent": True}),
        rec(3, decision="ask", latency_ms=1.0, taint={"tainted": True}),
        rec(4, decision="none", latency_ms=3.0, mode="audit-only", would_be="deny"),
        rec(5, event="post", latency_ms=500.0),  # not a tool call
        rec(6, event="prompt"),
    )
    index = LogIndex(str(log))
    index.refresh()
    stats = index.stats()
    assert stats["calls"] == 4
    assert (stats["denied"], stats["asked"]) == (1, 2)
    assert stats["asks_per_100"] == 50.0
    assert stats["llm_calls"] == 1
    assert stats["llm_call_share"] == 0.25
    assert stats["latency_ms"]["p50"] == 2.0  # nearest rank over [1, 2, 3, 4]
    assert stats["latency_ms"]["p95"] == 4.0
    assert stats["would_be"] == {"deny": 1}
    assert stats["tainted_calls"] == 1
    assert stats["layers"]["llm"] == 1
    assert sum(b["n"] for b in stats["latency_ms"]["buckets"]) == 4
    assert index.stats(Query(decision="ask"))["calls"] == 2


@pytest.mark.parametrize(
    ("decided_by", "layer"),
    [
        ("rule:x", "rules"),
        ("rule", "rules"),
        ("gray-device-path", "gray"),
        ("llm", "llm"),
        ("llm-failure:timeout", "llm"),
        ("taint", "taint"),
        ("timeout", "daemon"),
        ("busy", "daemon"),
        ("internal-error", "daemon"),
        ("audit-only", "other"),  # a record of that mode: see record_layer
        ("no-decision-for-event", "other"),
        (None, "other"),
        (3, "other"),
    ],
)
def test_layers(decided_by: object, layer: str) -> None:
    assert layer_of(decided_by) == layer


def test_percentile_is_nearest_rank() -> None:
    assert percentile([], 50) is None
    assert percentile([5.0], 95) == 5.0
    assert percentile([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0], 95) == 10.0
    assert percentile([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0], 50) == 5.0


def test_odd_field_types_do_not_break_the_index(log: Path) -> None:
    write(
        log,
        {"event": 3, "ts": "not a time", "latency_ms": True, "rules": "x", "taint": [1]},
        {"ts": None, "llm": "yes", "target": ["a"], "command": 5},
    )
    index = LogIndex(str(log))
    assert index.refresh() == 2
    page = index.page(Query())
    assert len(page["rows"]) == 2
    assert all(r["latency_ms"] is None for r in page["rows"])
    assert index.stats()["calls"] == 0
    assert index.page(Query(since=0.0))["rows"] == []  # no time: not in any time range
