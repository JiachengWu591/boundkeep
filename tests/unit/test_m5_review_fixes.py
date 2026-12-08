"""The M5 self-review's findings and the mutants that survived the first M5 tests (spec §11
"Web 日志查看器", revision 65; docs/reports/M5.md §6).

S-n: the security review; C-n: the index review; M: a surviving mutant's missing test.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")
from starlette.testclient import TestClient

from boundkeep import cli, protocol
from boundkeep.daemon import pipeline
from boundkeep.daemon.server import TARGET_CHARS, build_record
from boundkeep.logstore import AuditLog, open_for_reading
from boundkeep.policy import default_policy_text, parse_policy_text
from boundkeep.redact import redact_obj
from boundkeep.web import logindex
from boundkeep.web.app import create_app
from boundkeep.web.logindex import (
    MAX_PAGE,
    MAX_RULES,
    LogIndex,
    Query,
    percentile,
    record_layer,
)
from boundkeep.web.security import CSP, Gate, Guard, allowed_hosts, host_name
from tests.unit.test_m5_logindex import SECRET, rec, write
from tests.unit.test_m5_web_app import BASE, PORT, TOKEN

KEY = "sk-" + "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6"  # made up, key-shaped


def seqs(page: dict[str, Any]) -> list[int]:
    return [r["seq"] for r in page["rows"]]


def summaries(index: LogIndex) -> list[str]:
    return [r["summary"] for r in index.page(Query(), limit=MAX_PAGE)["rows"]]


def app_client(log: Path, **kw: Any) -> TestClient:
    options: dict[str, Any] = {"poll_s": 0.05, "keepalive_s": 0.1, "stream_limit_s": 0.4}
    options.update(kw)
    app = create_app(LogIndex(str(log)), port=PORT, gate=Gate(TOKEN), **options)
    client = TestClient(app, base_url=BASE, follow_redirects=False)
    assert client.get(f"/login?token={TOKEN}").status_code == 303
    return client


def stream_rows(text: str) -> list[int]:
    out: list[int] = []
    for block in text.split("\n\n"):
        if block.startswith("event: rows"):
            data = block.split("data: ", 1)[1]
            out += [r["seq"] for r in json.loads(data)]
    return out


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


# ------------------------------------------------------- S-1: what is kept in memory is redacted


def test_labels_kept_in_memory_are_redacted_and_still_filter(log: Path) -> None:
    write(
        log,
        rec(1, session_id=f"s-{KEY}", rules=[f"r-{KEY}"], decision=f"ask {KEY}"),
        rec(2, tool_name=f"T {KEY}", would_be=f"deny {KEY}"),
    )
    index = LogIndex(str(log))
    index.refresh()
    shown = json.dumps([index.sessions(), index.stats(), index.page(Query())])
    assert KEY not in shown
    assert KEY[:12] not in shown
    label = next(s["session"] for s in index.sessions() if s["session"] != "s1")
    assert seqs(index.page(Query(session=label))) == [1]  # the page filters by what it was shown
    rule = index.page(Query(session=label))["rows"][0]["rules"][0]
    assert seqs(index.page(Query(rule=rule))) == [1]


# ----------------------------------------- S-2, S-3, C-1: odd numbers and surrogates are not fatal


def test_numbers_json_does_not_allow_are_bad_lines_and_a_huge_integer_is_harmless(
    log: Path,
) -> None:
    good = json.dumps(rec(1))
    bad = [
        good.replace('"latency_ms": 1.0', f'"latency_ms": {v}')
        for v in ("NaN", "Infinity", "-Infinity", "1e999")
    ]
    huge = json.dumps(rec(2)).replace('"latency_ms": 2.0', '"latency_ms": ' + "9" * 400)
    log.write_text("\n".join([good, *bad, huge, json.dumps(rec(3))]) + "\n", encoding="utf-8")
    index = LogIndex(str(log))
    assert index.refresh() == 3
    page = index.page(Query())
    assert seqs(page) == [3, 2, 1]
    assert page["skipped_lines"] == 4
    assert page["rows"][1]["latency_ms"] is None
    client = app_client(log)
    for url in (
        "/api/events",
        "/api/events/2",
        "/api/stats",
        "/api/sessions",
        "/api/timeline?session=s1",
    ):
        answer = client.get(url)
        assert answer.status_code == 200, url
        json.loads(answer.text)


def test_a_lone_surrogate_is_sent_as_an_escape(log: Path) -> None:
    log.write_text(
        json.dumps(rec(1)) + "\n" + json.dumps(rec(2, command="ls \udc80x")) + "\n",
        encoding="utf-8",
    )
    client = app_client(log)
    for url in ("/api/events", "/api/events/2", "/api/timeline?session=s1", "/api/stats"):
        answer = client.get(url)
        assert answer.status_code == 200, url
        assert answer.content.isascii()
    assert "\\udc80" in client.get("/api/events/2").text
    with client.stream("GET", "/api/stream?after=0") as answer:
        text = b"".join(answer.iter_bytes()).decode("ascii")
    assert stream_rows(text) == [1, 2]


def test_a_record_that_breaks_reading_is_a_bad_line(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(log, rec(1), rec(2, decision="boom"), rec(3))
    original = logindex.Entry.__init__

    def touchy(self: Any, *args: Any) -> None:
        if args[4].get("decision") == "boom":
            raise TypeError("odd record")
        original(self, *args)

    monkeypatch.setattr(logindex.Entry, "__init__", touchy)
    index = LogIndex(str(log))
    assert index.refresh() == 2
    assert index.page(Query())["skipped_lines"] == 1


# ------------------------------------------------------------------- S-4: the search's budget


def _slow(obj: object) -> object:
    time.sleep(0.004)
    return redact_obj(obj)


def test_a_search_that_runs_out_of_time_says_where_it_got_to_and_goes_on_from_there(
    log: Path,
) -> None:
    write(log, rec(1, command="find [x here"), *(rec(n, command="plain") for n in range(2, 101)))
    index = LogIndex(str(log), redactor=_slow)
    index.refresh()
    found: list[int] = []
    before: int | None = None
    partial = 0
    for _ in range(100):
        page = index.page(Query(text="[x"), before=before, budget_s=0.05)
        found += seqs(page)
        partial += page["partial"]
        assert page["matching"] is None or page["partial"] is False
        if page["next_before"] is None:
            break
        assert before is None or page["next_before"] < before  # always moves on
        before = page["next_before"]
    assert found == [1]
    assert partial >= 2


def test_a_search_with_no_time_left_still_moves_on(log: Path) -> None:
    write(log, rec(1, command="find [x here"), *(rec(n, command="plain") for n in range(2, 6)))
    index = LogIndex(str(log))
    index.refresh()
    found: list[int] = []
    before: int | None = None
    for _ in range(10):
        page = index.page(Query(text="[x"), before=before, budget_s=0.0)
        found += seqs(page)
        if page["next_before"] is None:
            break
        before = page["next_before"]
    assert found == [1]


def test_a_slow_search_does_not_hold_up_the_rest(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, 301)))
    index = LogIndex(str(log), redactor=_slow)
    index.refresh()
    worker = threading.Thread(target=lambda: index.page(Query(text="[nowhere"), budget_s=10.0))
    worker.start()
    time.sleep(0.1)
    started = time.perf_counter()
    index.stats()
    index.sessions()
    index.refresh()
    waited = time.perf_counter() - started
    worker.join()
    assert waited < 0.5


# --------------------------------------------------------------------- S-5: IPv6 --unsafe-bind


def test_an_ipv6_address_is_named_the_way_browsers_send_it(tmp_path: Path) -> None:
    assert host_name("::1") == "[::1]"
    assert host_name("0:0:0:0:0:0:0:1") == "[::1]"
    assert host_name("LOCALHOST") == "localhost"
    assert host_name("010.1.2.3") == "010.1.2.3"  # not an address Python accepts: as given
    assert f"[::1]:{PORT}" in allowed_hosts(PORT, "0:0:0:0:0:0:0:1")
    log = tmp_path / "audit.jsonl"
    write(log, rec(1))
    client = app_client(log, extra_host="0:0:0:0:0:0:0:1")
    v6 = {"host": f"[::1]:{PORT}", "origin": f"http://[::1]:{PORT}"}
    assert client.get("/api/events", headers=v6).status_code == 200
    assert client.get("/api/events", headers={"host": f"::1:{PORT}"}).status_code == 403


# ---------------------------------------------------------------------- S-6: HEAD on the stream


def test_head_on_the_stream_answers_at_once(log: Path) -> None:
    write(log, rec(1))
    client = app_client(log, stream_limit_s=30.0)
    started = time.perf_counter()
    answer = client.head("/api/stream")
    assert answer.status_code == 200
    assert answer.headers["content-type"].startswith("text/event-stream")
    assert time.perf_counter() - started < 5.0


# ------------------------------------------------------------- C-2: rotation between two steps


def test_a_rotation_between_looking_and_reading_loses_nothing(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(log, rec(1), rec(2))
    rotated: list[bool] = []

    def rotating(path: str) -> Any:
        if not rotated and os.path.basename(path) == "audit.jsonl":
            rotated.append(True)
            os.replace(log, f"{log}.1")
            write(log, rec(9))
        return open_for_reading(path)

    monkeypatch.setattr(logindex, "open_for_reading", rotating)
    index = LogIndex(str(log), backups=2)
    assert index.refresh() == 0  # looked at audit.jsonl, rotated before it could be read: nothing
    assert index.refresh() == 3
    assert summaries(index) == ["Get-Item f9.txt", "Get-Item f2.txt", "Get-Item f1.txt"]
    assert index.page(Query())["skipped_lines"] == 0


def test_a_detail_never_comes_from_a_file_that_took_the_name(log: Path) -> None:
    write(log, rec(1), rec(2))
    index = LogIndex(str(log), backups=2)
    index.refresh()
    os.replace(log, f"{log}.1")
    write(log, rec(7), rec(8))
    early = index.detail(1)  # before the index looked again: not record 7
    assert early is None or early["record"]["command"] == "Get-Item f1.txt"
    index.refresh()
    detail = index.detail(1)
    assert detail is not None
    assert detail["record"]["command"] == "Get-Item f1.txt"


# ----------------------------------------------------------------- C-3: the search's pre-filter


def test_search_finds_text_that_only_redaction_wrote(log: Path) -> None:
    write(log, rec(1, command=f"export API_TOKEN={KEY}"), rec(2, command="export COLOR=[red]"))
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(text="api_token=[redacted]"))) == [1]


def test_search_finds_text_behind_a_slash_escape(log: Path) -> None:
    line = json.dumps(rec(1, command="cat /etc/hosts")).replace("/", "\\/")
    log.write_text(line + "\n" + json.dumps(rec(2)) + "\n", encoding="utf-8")
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(text="/etc/hosts"))) == [1]


def test_search_stays_within_one_field(log: Path) -> None:
    write(
        log,
        rec(1, command="alpha", reason="beta"),
        rec(2, command="alpha\nbeta"),
        rec(3, command="x [alpha", reason="beta] y"),  # looked at whole: "[" skips the pre-filter
        rec(4, command="x [alpha\nbeta] y"),
    )
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(text="alpha\nbeta"))) == [4, 2]
    assert seqs(index.page(Query(text="[alpha\nbeta]"))) == [4]


def test_search_finds_escaped_text_as_the_audit_log_writes_it(log: Path) -> None:
    writer = AuditLog(str(log))  # the real writer: ensure_ascii=False, so 数据 is not \u-escaped
    writer.append(rec(1, command="type C:\\数据\\Notes.txt"))
    writer.append(rec(2, command="type other.txt"))
    assert b"\\u" not in log.read_bytes()
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(text="c:\\数据\\notes"))) == [1]


# -------------------------------------------------------------- C-4: the stream skips nothing


def test_follow_returns_every_new_record_once_in_order(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, 452)))
    index = LogIndex(str(log))
    index.refresh()
    got: list[int] = []
    last, more = 1, True
    while more:
        rows, last, more = index.follow(Query(), last)
        got += [r["seq"] for r in rows]
    assert got == list(range(2, 452))
    assert last == 451


def test_follow_moves_on_over_records_that_do_not_match(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, 451)))
    index = LogIndex(str(log))
    index.refresh()
    rows, last, more = index.follow(Query(text="nowhere"), 0, window=100)
    assert (rows, last, more) == ([], 100, True)
    rows, last, more = index.follow(Query(text="nowhere"), last, window=1000)
    assert (rows, last, more) == ([], 450, False)


@pytest.mark.parametrize("text", [None, "get-item"])
@pytest.mark.parametrize("new_file", [True, False])
def test_the_stream_waits_for_a_record_whose_file_was_just_rotated(
    log: Path, text: str | None, new_file: bool
) -> None:
    write(log, rec(1), rec(2))
    index = LogIndex(str(log), backups=2)
    index.refresh()
    write(log, rec(3))
    index.refresh()
    os.replace(log, f"{log}.1")  # rotated after the stream's refresh, before its look
    if new_file:  # the next record already in a new file; or the name still free
        write(log, rec(4))
    rows, last, more = index.follow(Query(text=text), 2)
    assert (rows, last, more) == ([], 2, False)  # not past record 3
    index.refresh()
    rows, last, more = index.follow(Query(text=text), last)
    assert [r["seq"] for r in rows] == ([3, 4] if new_file else [3])
    assert more is False


def test_the_stream_sends_a_burst_whole(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, 302)))
    client = app_client(log)
    with client.stream("GET", "/api/stream?after=1") as answer:
        text = b"".join(answer.iter_bytes()).decode("utf-8")
    assert stream_rows(text) == list(range(2, 302))


def test_a_reconnecting_stream_goes_on_from_its_last_id(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, 7)))
    client = app_client(log)
    with client.stream("GET", "/api/stream?after=1", headers={"last-event-id": "4"}) as answer:
        text = b"".join(answer.iter_bytes()).decode("utf-8")
    assert stream_rows(text) == [5, 6]
    with client.stream("GET", "/api/stream?after=1", headers={"last-event-id": "x4"}) as answer:
        text = b"".join(answer.iter_bytes()).decode("utf-8")
    assert stream_rows(text) == [2, 3, 4, 5, 6]  # not a number: the URL's ``after``


# ------------------------------------------------------------------ C-5: audit-only's layer


def test_audit_only_records_say_which_layer_would_have_decided(log: Path) -> None:
    policy = parse_policy_text(default_policy_text(), home="C:\\Users\\bob")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "echo BOUNDKEEP_CANARY"},
        "cwd": "E:\\proj",
        "project_dir": "E:\\proj",
    }
    decision = pipeline.decide(
        "pre", payload, mode="audit-only", policy=policy, policy_error=None,
        platform="windows", env={"USERPROFILE": "C:\\Users\\bob"}, home="C:\\Users\\bob",
    )  # fmt: skip
    assert decision.decided_by == "audit-only"
    assert decision.would_be_by is not None
    assert decision.would_be_by.startswith("rule")
    record = build_record(
        protocol.Request("r1", "pre", payload), decision, mode="audit-only", latency_ms=1.0
    )
    assert record["would_be_by"] == decision.would_be_by
    assert record_layer(record) == "rules"
    enforce = pipeline.decide(
        "pre", payload, mode="enforce", policy=policy, policy_error=None,
        platform="windows", env={"USERPROFILE": "C:\\Users\\bob"}, home="C:\\Users\\bob",
    )  # fmt: skip
    assert enforce.would_be_by is None
    assert "would_be_by" not in build_record(
        protocol.Request("r2", "pre", payload), enforce, mode="enforce", latency_ms=1.0
    )
    write(
        log,
        rec(1, decided_by="audit-only", would_be_by="gray-unanalysed", decision="none"),
        rec(2, decided_by="audit-only", decision="none"),  # written before revision 65
    )
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(layer="gray"))) == [1]
    assert seqs(index.page(Query(layer="mode"))) == [2]
    assert index.stats()["layers"]["gray"] == 1
    assert index.detail(1)["layer"] == "gray"  # type: ignore[index]


# --------------------------------------------------------------- C-6: taint windows go on


def test_taint_windows_are_not_cut_by_records_without_taint(log: Path) -> None:
    write(
        log,
        rec(1, taint={"tainted": True}),
        rec(2, event="post"),
        rec(3, taint={"tainted": True}),
        rec(4, event="post"),
        rec(5, taint={"tainted": False}),
        rec(6, event="prompt"),
        rec(7, taint={"tainted": True}),
    )
    index = LogIndex(str(log))
    index.refresh()
    assert index.timeline("s1")["taint_windows"] == [[1, 3], [7, 7]]
    assert index.sessions()[0]["tainted"] is True
    assert [r["tainted"] for r in index.timeline("s1")["rows"]] == [
        True,
        False,
        True,
        False,
        False,
        False,
        True,
    ]


# -------------------------------------------------------- C-7: a file emptied and written again


def test_a_file_emptied_and_written_longer_is_read_from_its_start(log: Path) -> None:
    write(log, rec(1), rec(2))
    index = LogIndex(str(log))
    index.refresh()
    with log.open("r+b") as f:
        f.truncate(0)
    write(log, *(rec(n, command=f"a longer command number {n}") for n in range(10, 15)))
    index.refresh()
    page = index.page(Query())
    assert [r["summary"] for r in page["rows"]] == [
        f"a longer command number {n}" for n in range(14, 9, -1)
    ]
    assert page["skipped_lines"] == 0
    assert page["matching"] == 5


# ------------------------------------------------------------------- C-8: all the rule ids


def test_every_rule_id_filters_up_to_the_cap(log: Path) -> None:
    write(
        log,
        rec(1, rules=[f"rule-{i}" for i in range(11)]),
        rec(2, rules=[f"x-{i}" for i in range(70)]),
    )
    index = LogIndex(str(log))
    index.refresh()
    assert seqs(index.page(Query(rule="rule-10"))) == [1]
    assert seqs(index.page(Query(rule=f"x-{MAX_RULES - 1}"))) == [2]
    assert seqs(index.page(Query(rule=f"x-{MAX_RULES}"))) == []
    assert index.detail(2)["record"]["rules"][-1] == "x-69"  # type: ignore[index]


# ---------------------------------------------------- C-9: a URL password cut by the length


def test_a_url_password_cut_by_the_target_limit_is_not_kept(tmp_path: Path) -> None:
    password = "Zx9Qw8Er7Ty6Ui5Op4Lk"
    query = "x" * (TARGET_CHARS - 20) + " https://alice:" + password + "@example.invalid/a"
    assert query.index(password) < TARGET_CHARS < query.index("@")  # the cut falls inside it
    payload = {"tool_name": "WebSearch", "tool_input": {"query": query}, "session_id": "s"}
    record = build_record(
        protocol.Request("r1", "pre", payload),
        pipeline.Decision("none", "", "no-rule"),
        mode="enforce",
        latency_ms=1.0,
    )
    path = tmp_path / "audit.jsonl"
    assert AuditLog(str(path)).append(record)
    text = path.read_text("utf-8")
    for start in range(len(password) - 4):
        assert password[start : start + 5] not in text
    assert "truncated" in text


# --------------------------------------------------------- C-10: the count is for the whole log


def test_the_count_does_not_shrink_on_later_pages(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, 11)))
    index = LogIndex(str(log))
    index.refresh()
    first = index.page(Query(), limit=4)
    second = index.page(Query(), before=first["next_before"], limit=4)
    assert (first["matching"], second["matching"]) == (10, 10)
    text_first = index.page(Query(text="get-item"), limit=20)
    assert text_first["matching"] == 10
    text_later = index.page(Query(text="get-item"), before=5, limit=20)
    assert text_later["matching"] is None
    assert seqs(text_later) == [4, 3, 2, 1]


# --------------------------------------------- C-11: reading does not block the writer's rename


def test_a_reader_does_not_stop_the_writer_from_renaming(log: Path) -> None:
    write(log, rec(1))
    with open_for_reading(str(log)) as handle:
        os.replace(log, f"{log}.1")  # Python's open() would make this fail on Windows
        assert b"Get-Item f1.txt" in handle.read()


def test_rotation_works_while_the_viewer_reads(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    writer = AuditLog(str(path), max_bytes=400, backups=3)
    writer.append(rec(1))
    index = LogIndex(str(path), backups=3)
    index.refresh()
    with open_for_reading(str(path)):  # the viewer in the middle of a page
        for n in range(2, 6):
            writer.append(rec(n))
    assert writer.last_error is None
    assert (tmp_path / "audit.jsonl.1").exists()


# ------------------------------------------------------------------- M: surviving mutants


async def _call(app: Any, scope: dict[str, Any]) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    return sent


def test_a_request_without_host_is_refused(log: Path) -> None:
    write(log, rec(1))
    app = create_app(LogIndex(str(log)), port=PORT, gate=Gate(TOKEN))
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/events",
        "headers": [],
        "query_string": b"",
    }
    sent = asyncio.run(_call(app, scope))
    assert sent[0]["status"] == 403
    assert b"Get-Item" not in b"".join(m.get("body", b"") for m in sent)


def test_a_session_cookie_must_be_the_session(log: Path) -> None:
    write(log, rec(1))
    gate = Gate(TOKEN)
    app = create_app(LogIndex(str(log)), port=PORT, gate=gate)
    first = TestClient(app, base_url=BASE, follow_redirects=False)
    assert first.get(f"/login?token={TOKEN}").status_code == 303
    name = gate.cookie
    session = first.cookies.get(name)
    other = TestClient(app, base_url=BASE, follow_redirects=False)
    assert other.get("/api/events", headers={"cookie": f"{name}=forged"}).status_code == 401
    assert other.get("/api/events", headers={"cookie": f"{name}={session}x"}).status_code == 401
    assert other.get("/api/events", headers={"cookie": f"{name}={session}"}).status_code == 200
    # the name matters: the session under the old fixed name, or another start's name, is nothing
    for wrong in ("bk_session", Gate(TOKEN).cookie, name.upper()):
        assert other.get("/api/events", headers={"cookie": f"{wrong}={session}"}).status_code == 401


def test_the_content_security_policy_is_exactly_the_spec() -> None:
    assert CSP == (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


def test_headers_from_the_app_cannot_loosen_the_guard() -> None:
    async def loose(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"access-control-allow-origin", b"*"),
            (b"access-control-allow-credentials", b"true"),
            (b"content-security-policy", b"default-src *"),
            (b"server", b"x"),
            (b"content-type", b"text/plain"),
        ]})  # fmt: skip
        await send({"type": "http.response.body", "body": b"ok"})

    client = TestClient(
        Guard(loose, port=PORT, gate=Gate(TOKEN)), base_url=BASE, follow_redirects=False
    )
    assert client.get(f"/login?token={TOKEN}").status_code == 303
    answer = client.get("/anything")
    assert answer.status_code == 200
    assert answer.headers.get_list("content-security-policy") == [CSP]
    for name in ("access-control-allow-origin", "access-control-allow-credentials", "server"):
        assert name not in answer.headers


def test_a_number_must_be_ascii_digits(log: Path) -> None:
    write(log, rec(1))
    client = app_client(log)
    assert client.get("/api/events?limit=\u0663").status_code == 400  # ARABIC-INDIC DIGIT THREE


def test_a_stream_without_a_position_starts_at_the_end(log: Path) -> None:
    write(log, rec(1), rec(2), rec(3))
    client = app_client(log)
    with client.stream("GET", "/api/stream") as answer:
        text = b"".join(answer.iter_bytes()).decode("utf-8")
    assert stream_rows(text) == []


def test_records_of_a_file_rotation_dropped_leave_the_counts(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    writer = AuditLog(str(path), max_bytes=500, backups=1)
    index = LogIndex(str(path), backups=1)
    for n in range(1, 13):
        writer.append(rec(n))
        index.refresh()
    on_disk = sum(
        len([x for x in p.read_text("utf-8").splitlines() if x])
        for p in (path, tmp_path / "audit.jsonl.1")
        if p.exists()
    )
    assert on_disk < 12
    assert index.stats()["events"] == on_disk
    assert index.page(Query())["matching"] == on_disk
    assert index.detail(1) is None  # its file is gone: a gap, not the next record


def test_a_line_across_read_blocks_is_read_whole(
    log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logindex, "_READ_BLOCK", 50)
    write(log, *(rec(n) for n in range(1, 6)))
    index = LogIndex(str(log))
    assert index.refresh() == 5
    assert summaries(index) == [f"Get-Item f{n}.txt" for n in range(5, 0, -1)]
    assert index.page(Query())["skipped_lines"] == 0


def test_percentile_rounds_the_rank_up() -> None:
    assert percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50) == 3.0
    assert percentile([float(n) for n in range(1, 11)], 21) == 3.0


def test_detail_of_a_number_with_no_record_is_none(log: Path) -> None:
    write(log, rec(1), rec(2))
    index = LogIndex(str(log))
    index.refresh()
    assert index.detail(0) is None
    assert index.detail(3) is None


def test_a_page_is_never_more_than_max_page(log: Path) -> None:
    write(log, *(rec(n) for n in range(1, MAX_PAGE + 31)))
    index = LogIndex(str(log))
    index.refresh()
    page = index.page(Query(), limit=10**6)
    assert len(page["rows"]) == MAX_PAGE
    assert page["next_before"] == 31
    assert index.page(Query(), before=31, limit=30)["next_before"] is None  # exactly a page
    assert len(index.page(Query(text="get-item"), limit=10**6)["rows"]) == MAX_PAGE


def test_a_row_shows_the_target_of_a_non_shell_tool(log: Path) -> None:
    write(log, rec(1, command=None, tool_name="Read", target={"file_path": "C:/p/x.py"}))
    index = LogIndex(str(log))
    index.refresh()
    assert index.page(Query())["rows"][0]["summary"] == "file_path=C:/p/x.py"


def test_the_text_log_escapes_control_characters_in_a_target() -> None:
    shown = cli._summary({"tool_name": "Read", "target": {"file_path": "a\x1b[31mb\x07"}})
    assert "\x1b" not in shown
    assert "\x07" not in shown
    assert "file_path=a" in shown


def test_the_secret_used_by_the_first_tests_stays_hidden(log: Path) -> None:
    # the earlier SECRET (test_m5_logindex) through the new code paths: labels and the stream
    write(log, rec(1, session_id=f"s {SECRET}", command=f"echo {SECRET}"))
    index = LogIndex(str(log))
    index.refresh()
    rows, _, _ = index.follow(Query(), 0)
    assert SECRET not in json.dumps([rows, index.sessions()])
