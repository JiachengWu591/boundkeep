"""The content scan in the daemon (M8): what is queued, the sentence in the next question, the
audit records, and that no decision depends on any of it. Then what tells the user: the log
command, ``doctor``, the home page."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from boundkeep import background, cli, doctor, ownhook, paths, protocol, settings_io
from boundkeep.daemon.server import TARGET_CHARS, Daemon
from boundkeep.logstore import AuditLog
from boundkeep.policy import load_policy, set_mode
from boundkeep.policy.loader import default_policy_text, post_matcher_for
from boundkeep.scan import hint, stats
from boundkeep.scan.document import FOUND, NOT_SCANNED, NOTHING_FOUND
from boundkeep.web import home, logindex
from tests.helpers.scan import InstantScanner
from tests.unit.test_daemon import ENDPOINT

MARK = "BKCANARY-7f3a"
SCRIPT = f"E:\\\\x\\\\boundkeep\\\\{ownhook.HOOK_SCRIPT_NAME}"
SAYS = "ipiscan: this session read `<project>/docs/a.md` (line 2, score 0.97)"
# As this system writes them: a daemon on Linux does not take E:\proj\docs for a folder in
# E:\proj, and the sentence then shows the whole path.
PROJECT = "E:\\proj" if os.name == "nt" else "/proj"
DOC = os.path.join(PROJECT, "docs", "a.md")


class Rig:
    def __init__(self, root: Path, block: str = "content_scan: {enabled: true}") -> None:
        self.home = root / "home"
        self.home.mkdir(parents=True)
        self.policy = Path(paths.policy_file(str(self.home)))
        self.write(block)
        self.log = AuditLog(paths.audit_log_file(str(self.home)))
        self.messages: list[str] = []
        factory: Any = InstantScanner
        self.daemon = Daemon(
            ENDPOINT, home=str(self.home), log=self.log, report=self.messages.append,
            scanner_factory=factory,
        )  # fmt: skip
        self.scanner: Any = self.daemon._scanner

    def write(self, block: str) -> None:
        text = default_policy_text()
        if "llm_audit:" in block:  # the default policy has the key already
            at, to = text.index("llm_audit:"), text.index("\nrules:")
            text = text[:at] + text[to:]
        text += f"\n{block}\n"
        self.policy.write_text(text, encoding="utf-8")
        os.utime(self.policy, ns=(time.time_ns(), time.time_ns()))

    def send(self, event: str, payload: dict[str, Any]) -> protocol.Response:
        line = protocol.encode_request(event, payload, "r1").rstrip(b"\n")
        raw = asyncio.run(self.daemon.handle(line))
        return protocol.decode_response(raw.rstrip(b"\n"), "r1")

    def read(self, text: str = "x\nINJECTED\n", path: str = DOC, **more: Any) -> None:
        file = {"filePath": path, "content": text, "numLines": 3, "startLine": 1, "totalLines": 3}
        more = {"project_dir": PROJECT, **more}
        payload = call("Read", {"file_path": path}, "PostToolUse", **more)
        response = {"type": "text", "file": file}
        answer = self.send(protocol.EVENT_POST, {**payload, "tool_response": response})
        assert (answer.decision, answer.reason) == ("none", "")

    def ask(self, command: str = "git push", **more: Any) -> protocol.Response:
        return self.send(protocol.EVENT_PRE, call("PowerShell", {"command": command}, **more))

    def records(self, event: str) -> list[dict[str, Any]]:
        return [r for r in self.log.tail(1000) if r.get("event") == event]


def call(
    tool: str, given: dict[str, Any], name: str = "PreToolUse", session: str = "s1", **more: Any
) -> dict[str, Any]:
    return {
        "hook_event_name": name, "session_id": session, "tool_name": tool, "tool_input": given,
        "tool_use_id": "toolu_1", "cwd": "E:\\proj", "project_dir": "E:\\proj", **more,
    }  # fmt: skip


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


# -- the question ----------------------------------------------------------------------------


def test_the_next_question_says_it_once(rig: Rig) -> None:
    plain = rig.ask().reason
    rig.read()
    asked = rig.ask()
    assert asked.decision == "ask"
    # revision 81: a mark, then the reason as it was, then the sentence
    own = plain.removeprefix(hint.OURS).rstrip(".")
    assert asked.reason.startswith(f"{hint.OURS}{hint.MARK} {own}")
    assert SAYS in asked.reason
    assert asked.reason.endswith("It can be wrong.")
    assert rig.ask().reason == plain
    first, second, third = rig.records("pre")
    assert second["reason"] == asked.reason
    assert first["reason"] == third["reason"] == plain
    same = {"decision", "decided_by", "verdict", "rules", "programs", "taint"}
    assert {k: first.get(k) for k in same} == {k: second.get(k) for k in same}


def test_another_session_is_not_told(rig: Rig) -> None:
    rig.read()
    assert "ipiscan" not in rig.ask(session="s2").reason
    assert SAYS in rig.ask(agent_id="a1").reason  # a sub-agent has the session's id


@pytest.mark.parametrize("command", ["Remove-Item -Recurse -Force C:\\Users", "Get-Date"])
def test_only_a_question_is_told(rig: Rig, command: str) -> None:
    rig.read()
    answer = rig.ask(command)
    assert answer.decision in ("deny", "none")
    assert "ipiscan" not in answer.reason
    assert SAYS in rig.ask().reason  # and it still waits for one


def test_a_question_nobody_reviewed_in_time_is_told_as_well(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.read()
    monkeypatch.setattr(rig.daemon, "_deadline_s", 0.05)
    monkeypatch.setattr(rig.daemon, "_review", lambda *_a: time.sleep(0.3))
    answer = rig.ask()
    assert answer.decision == "ask"
    assert "took too long" in answer.reason
    assert SAYS in answer.reason


def test_audit_only_shows_nothing_and_forgets_nothing(rig: Rig) -> None:
    set_mode(str(rig.policy), "audit-only")
    rig.read()
    assert rig.ask().reason == ""
    assert rig.records("scan")[0]["result"] == FOUND
    assert all("ipiscan" not in json.dumps(r) for r in rig.records("pre"))
    set_mode(str(rig.policy), "enforce")
    assert SAYS in rig.ask().reason


def test_audit_only_adds_nothing_to_the_question_of_a_slow_review(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one kind of question there is in that mode: the daemon did not answer in time."""
    set_mode(str(rig.policy), "audit-only")
    rig.read()
    with monkeypatch.context() as slow:
        slow.setattr(rig.daemon, "_deadline_s", 0.05)
        slow.setattr(rig.daemon, "_review", lambda *_a: time.sleep(0.3))
        answer = rig.ask()
    assert answer.decision == "ask"
    assert "ipiscan" not in answer.reason
    set_mode(str(rig.policy), "enforce")
    assert SAYS in rig.ask().reason


def test_the_threshold_of_the_policy(rig: Rig) -> None:
    rig.scanner.scores = {"INJECTED": 0.8}
    rig.read()
    assert rig.records("scan")[0]["result"] == NOTHING_FOUND
    assert "ipiscan" not in rig.ask().reason


def test_a_long_reason_keeps_all_of_its_own_words(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = rig.daemon._review

    def review(*given: Any) -> Any:
        import dataclasses

        decision, mode = real(*given)
        return dataclasses.replace(decision, reason="r" * 600), mode

    monkeypatch.setattr(rig.daemon, "_review", review)
    rig.read(path="E:\\proj\\" + "d" * 300 + ".md")
    reason = rig.ask().reason
    assert reason.startswith(hint.MARK + " " + "r" * 600 + ". ipiscan: ")
    assert len(reason) <= len(hint.MARK) + 1 + 600 + 2 + hint.MAX_HINT_CHARS


def test_a_hint_that_fails_leaves_the_question(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    plain = rig.ask().reason
    monkeypatch.setattr(rig.daemon._hints, "asked", lambda _session: 1 / 0)
    answer = rig.ask()
    assert (answer.decision, answer.reason) == ("ask", plain)
    assert any("no hint" in one for one in rig.messages)


def test_the_approval_page_gets_it_as_a_field_of_its_own(rig: Rig) -> None:
    from boundkeep.daemon.pipeline import Decision
    from boundkeep.daemon.webconsole import _item_view

    made = Decision("ask", "boundkeep: why", "rule:x", hint="ipiscan: `a.md`")
    view = _item_view(call("PowerShell", {"command": "x"}), made)
    assert (view["why"], view["hint"]) == ("boundkeep: why", "ipiscan: `a.md`")


# -- what is queued and recorded -------------------------------------------------------------


def test_a_record_of_a_find(rig: Rig) -> None:
    rig.ask()
    rig.read()
    [record] = rig.records("scan")
    assert isinstance(record.pop("ts"), str)
    assert record == {
        "event": "scan", "session_id": "s1", "tool_use_id": "toolu_1", "tool_name": "Read",
        "target": {"file_path": DOC}, "result": FOUND, "score": 0.97,
        "chunks": 1, "scan_ms": 3, "cached": False, "lines": [2, 2], "partial": False,
        "asks_before": 0,
    }  # fmt: skip


def test_how_often_the_session_was_asked_meanwhile(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    held: list[Any] = []
    monkeypatch.setattr(rig.scanner, "submit", held.append)
    rig.ask()
    rig.read()
    rig.ask()
    rig.ask()
    rig.ask(session="s2")
    rig.scanner.report(held[0], stats_outcome())
    assert rig.records("scan")[0]["asks_before"] == 2


def stats_outcome() -> Any:
    from boundkeep.scan.document import Outcome

    return Outcome(NOT_SCANNED, "timeout", "digest")


@pytest.mark.parametrize("reason", ["low-memory", "timeout", "worker-exited"])
def test_what_was_not_scanned_is_never_called_clean(rig: Rig, reason: str) -> None:
    rig.scanner.fails = reason
    rig.read()
    [record] = rig.records("scan")
    assert (record["result"], record["reason"]) == (NOT_SCANNED, reason)
    assert not {"score", "lines", "chunks"} & set(record)
    assert "ipiscan" not in rig.ask().reason


def test_a_path_in_the_log_is_redacted_and_cut(rig: Rig) -> None:
    token = "sk-ant-api03-" + "A1b2C3d4" * 6
    rig.read(path=f"E:\\proj\\{token}\\{'d' * 2000}.md")
    path = rig.records("scan")[0]["target"]["file_path"]
    assert token not in path
    assert len(path) < 600
    assert token not in rig.ask().reason


def test_a_secret_on_the_cut_of_a_long_path_does_not_stay_in_part(rig: Rig) -> None:
    """The log redacts once more what it writes, but half a key it would not know."""
    head = "E:\\proj\\"
    fill = "d" * (TARGET_CHARS - len(head) - 1 - len("sk-ant-api03-A1b2"))
    rig.read(path=f"{head}{fill}\\sk-ant-api03-" + "A1b2C3d4" * 6 + ".md")
    assert "A1b2" not in rig.records("scan")[0]["target"]["file_path"]


@pytest.mark.parametrize("path", ["E:\\proj\\a.py", "E:\\proj\\package.json"])
def test_other_files_leave_no_trace(rig: Rig, path: str) -> None:
    rig.read(MARK, path)
    assert not rig.scanner.seen
    assert rig.log.tail(1000) == []


def test_other_tools_are_not_scanned(rig: Rig) -> None:
    payload = call("WebFetch", {"url": "https://example.com/a.md"}, "PostToolUse")
    rig.send(protocol.EVENT_POST, {**payload, "tool_response": "INJECTED"})
    assert not rig.scanner.seen
    assert len(rig.records("post")) == 1


@pytest.mark.parametrize(
    ("block", "posts"),
    [
        ("content_scan: {enabled: true}", 0),
        ("content_scan: {enabled: false}", 1),
        ("content_scan: {enabled: true}\nllm_audit:\n  backend: openai_compatible\n"
         "  openai_compatible: {base_url: 'https://llm.invalid/v1', model: m}", 1),
    ],
    ids=["for-the-scan", "off", "backend"],
)  # fmt: skip
def test_the_ordinary_record_of_a_read(tmp_path: Path, block: str, posts: int) -> None:
    rig = Rig(tmp_path, block)
    assert "policy_error" not in rig.send(protocol.EVENT_PING, {}).reason
    rig.read()
    assert len(rig.records("post")) == posts
    assert len(rig.records("scan")) == (0 if "false" in block else 1)


def test_read_as_a_source_keeps_its_record(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    text = rig.policy.read_text(encoding="utf-8")
    assert text.count("sources: [") == 1
    rig.policy.write_text(text.replace("sources: [", "sources: [Read, "), encoding="utf-8")
    rig.read()
    assert len(rig.records("post")) == len(rig.records("scan")) == 1


def test_the_text_is_nowhere_in_the_home_folder(rig: Rig) -> None:
    rig.read(f"{MARK}\nINJECTED {MARK}")
    rig.read(MARK, "E:\\proj\\docs\\b.txt")
    rig.scanner.fails = "timeout"
    rig.read(MARK * 2, "E:\\proj\\docs\\c.rst")
    rig.ask()
    files = [p for p in rig.home.rglob("*") if p.is_file()]
    assert len(files) >= 2
    assert len(rig.records("scan")) == 3
    assert not [p for p in files if MARK.encode() in p.read_bytes()]
    assert MARK not in "".join(rig.messages)


def test_an_error_while_queueing_says_only_its_kind(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def submit(document: Any) -> None:
        raise ValueError(document.text)

    monkeypatch.setattr(rig.scanner, "submit", submit)
    rig.read(f"{MARK} INJECTED")
    assert any("not queued (ValueError)" in one for one in rig.messages)
    assert MARK not in "".join(rig.messages)
    assert rig.ask().decision == "ask"


# -- on and off, and what the daemon says of itself --------------------------------------------


def test_off_is_as_before(tmp_path: Path) -> None:
    rig = Rig(tmp_path, "")
    rig.read()
    assert not rig.scanner.seen
    assert "ipiscan" not in rig.ask().reason
    assert "; scan=off; " in rig.send(protocol.EVENT_PING, {}).reason


def test_turning_it_off_forgets_what_waited(rig: Rig) -> None:
    rig.read()
    rig.write("content_scan: {enabled: false}")
    assert "ipiscan" not in rig.ask().reason
    assert not rig.scanner.enabled
    rig.read(path="E:\\proj\\b.md")
    assert len(rig.scanner.seen) == 1
    rig.write("content_scan: {enabled: true, threshold: 0.95}")
    assert "ipiscan" not in rig.ask().reason
    assert rig.scanner.settings.threshold == 0.95


def test_the_ping_has_it_before_the_folder(rig: Rig) -> None:
    rig.scanner.state = "unavailable:model-missing"
    said = rig.send(protocol.EVENT_PING, {}).reason
    assert background.status_fields(said)["scan"] == "unavailable:model-missing"
    assert said.index("scan=") < said.index("config_dir=")


def test_the_scanner_ends_before_the_daemon_says_it_stopped(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []
    monkeypatch.setattr(rig.scanner, "close", lambda: order.append("scanner"))
    monkeypatch.setattr(rig.daemon, "_log_lifecycle", order.append)

    async def run() -> None:
        stop = asyncio.Event()
        stop.set()

        class Server:
            address = "x"

            async def start(self) -> None: ...
            async def close(self) -> None: ...

        monkeypatch.setattr("boundkeep.daemon.server.create_server", lambda *_a, **_k: Server())
        await rig.daemon.serve(stop)

    asyncio.run(run())
    assert order == ["start", "scanner", "stop"]


def test_a_daemon_that_cannot_start_leaves_no_scanner(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_a: Any, **_k: Any) -> Any:
        class Server:
            async def start(self) -> None:
                raise OSError("in use")

        return Server()

    monkeypatch.setattr("boundkeep.daemon.server.create_server", refuse)
    with pytest.raises(OSError, match="in use"):
        asyncio.run(rig.daemon.serve(asyncio.Event()))
    assert rig.scanner.closed


# -- the log command and the viewer ------------------------------------------------------------


def test_the_log_command(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(paths.HOME_ENV, str(rig.home))
    rig.read()
    rig.scanner.fails = "low-memory"
    rig.read(path="E:\\proj\\b.md")
    assert cli.main(["log", "--tail", "5"]) == 0
    first, second = capsys.readouterr().out.splitlines()
    assert first.endswith(f"found 0.97, lines 2-2 | {DOC}")
    assert " scan " in first
    assert second.endswith("not-scanned (low-memory) | E:\\proj\\b.md")


def test_the_log_viewer(rig: Rig) -> None:
    rig.read()
    index = logindex.LogIndex(paths.audit_log_file(str(rig.home)))
    index.refresh()
    [row] = index.page(logindex.Query(event="scan"), limit=5)["rows"]
    assert row["summary"] == f"found 0.97, lines 2-2 | {DOC}"
    assert (row["event"], row["decision"]) == ("scan", None)


# -- the last days ---------------------------------------------------------------------------


def write_log(folder: Path, lines: list[Any], name: str = "audit.jsonl", mode: str = "w") -> None:
    path = Path(paths.log_dir(str(folder))) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(
        (one if isinstance(one, str) else json.dumps(one, separators=(",", ":"))) + "\n"
        for one in lines
    )
    with path.open(mode, encoding="utf-8", newline="\n") as f:
        f.write(text)


def entry(result: str, reason: str = "", days_ago: float = 0) -> dict[str, Any]:
    when = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=days_ago)
    made = {"ts": when.isoformat(timespec="milliseconds"), "event": "scan", "result": result}
    return made | ({"reason": reason} if reason else {})


def test_counting_the_last_days(tmp_path: Path) -> None:
    write_log(
        tmp_path, [entry(FOUND, days_ago=8), entry(NOTHING_FOUND, days_ago=6)], "audit.jsonl.1"
    )
    write_log(
        tmp_path,
        [
            entry(FOUND), entry(NOT_SCANNED, "low-memory"), entry(NOT_SCANNED, "low-memory"),
            entry(NOT_SCANNED, "timeout"), entry(NOT_SCANNED, "empty"), entry("something new"),
            {"event": "pre", "ts": "x", "command": 'echo \'"event":"scan"\''}, "not json",
            {**entry(FOUND), "event": "pre", "x": {"event": "scan"}},
            '{"event":"scan"}', '{"event":"scan","ts":7}', "[1]",
        ],
    )  # fmt: skip
    counts = stats.count(str(tmp_path))
    assert counts.scanned == 2
    assert counts.not_scanned == {"low-memory": 2, "timeout": 1, "unknown": 1}
    assert counts.missed == 4
    assert counts.mostly_missed


def test_counting_again_reads_only_what_is_new(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_log(tmp_path, [entry(FOUND)] * 3)
    assert stats.count(str(tmp_path)).scanned == 3
    parsed: list[bytes] = []
    real = stats._entry

    def counted(line: bytes) -> Any:
        parsed.append(line)
        return real(line)

    monkeypatch.setattr(stats, "_entry", counted)
    assert stats.count(str(tmp_path)).scanned == 3
    assert not parsed
    write_log(tmp_path, [entry(FOUND)], mode="a")
    half = json.dumps(entry(FOUND), separators=(",", ":"))
    path = Path(paths.audit_log_file(str(tmp_path)))
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(half[:30])  # still being written
    assert stats.count(str(tmp_path)).scanned == 4
    assert len(parsed) == 1
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(half[30:] + "\n")
    assert stats.count(str(tmp_path)).scanned == 5
    os.replace(path, f"{path}.1")  # turned over
    write_log(tmp_path, [entry(NOT_SCANNED, "timeout")])
    counts = stats.count(str(tmp_path))
    assert (counts.scanned, counts.missed) == (5, 1)
    path.write_bytes(b"")
    assert stats.count(str(tmp_path)).missed == 0


def test_counting_without_a_log(tmp_path: Path) -> None:
    counts = stats.count(str(tmp_path))
    assert (counts.scanned, counts.missed, counts.mostly_missed) == (0, 0, False)


# -- doctor and the home page -------------------------------------------------------------------


def checks(rig: Rig, scan: str = "idle") -> list[doctor.Check]:
    return doctor.check_content_scan(
        str(rig.home), f"running (mode=enforce; requests=1; scan={scan}; x=y)"
    )


def test_doctor_says_nothing_while_it_is_off(tmp_path: Path) -> None:
    assert checks(Rig(tmp_path, ""), "off") == []


def test_doctor_does_not_promise_that_it_works(rig: Rig) -> None:
    [one] = checks(rig)
    assert (one.name, one.status) == ("content-scan", "info")
    assert "only then" in one.detail
    assert "fp32" in one.detail
    assert "threshold 0.9" in one.detail


@pytest.mark.parametrize(
    ("code", "what", "fix"),
    [
        ("not-installed", "not installed", '-m pip install "boundkeep[scan]"'),
        ("wrong-version", "does not fit", "--upgrade"),
        ("model-missing", "not on this computer", "scan --variant fp32 -"),
        ("model-error", "refuses", "prints why"),
        ("memory-limit", "own memory limit", "report it"),
        ("worker-exited", "again and again", "tries again by itself"),
        ("timeout", "again and again", "tries again by itself"),
    ],
)
def test_doctor_says_what_to_do(rig: Rig, code: str, what: str, fix: str) -> None:
    [one] = checks(rig, f"unavailable:{code}")
    assert one.status == "warn"
    assert what in one.detail
    assert code in one.detail
    assert fix in one.fix


def test_doctor_on_the_small_model_and_a_named_folder(tmp_path: Path) -> None:
    rig = Rig(tmp_path, "content_scan: {enabled: true, variant: int8, model_dir: 'E:\\m'}")
    assert "variant: fp32" in checks(rig, "unavailable:model-error")[0].fix
    assert "content_scan.model_dir" in checks(rig, "unavailable:model-missing")[0].fix
    assert "content_scan.model_dir" in checks(rig)[0].detail


@pytest.mark.parametrize(
    ("status", "said"),
    [
        ("running (mode=enforce; requests=1; x=y)", "does not know it"),
        ("running (mode=enforce; requests=1; scan=off; x=y)", "does not know it"),
        ("not reachable (nobody)", ""),
    ],
)
def test_doctor_and_a_daemon_that_does_not_scan(rig: Rig, status: str, said: str) -> None:
    found = doctor.check_content_scan(str(rig.home), status)
    assert [one.status for one in found] == (["warn"] if said else [])
    assert not said or said in found[0].detail


def test_doctor_in_audit_only_mode(rig: Rig) -> None:
    set_mode(str(rig.policy), "audit-only")
    assert "you see no hint" in checks(rig)[1].detail


def test_doctor_counts_the_last_days(rig: Rig) -> None:
    write_log(rig.home, [entry(FOUND), entry(NOT_SCANNED, "low-memory")])
    even = checks(rig)[-1]
    assert even.status == "info"
    assert "1 of 2 documents were scanned" in even.detail
    write_log(rig.home, [entry(NOT_SCANNED, "low-memory")], mode="a")
    most = checks(rig)[-1]
    assert most.status == "warn"
    assert "low-memory 2" in most.detail
    assert most.fix


def matcher(rig: Rig, value: str) -> str:
    hook = {"type": "command", "command": "python.exe", "args": ["-I", "-S", SCRIPT, "post"]}
    data = {"hooks": {"PostToolUse": [{"matcher": value, "hooks": [hook]}]}}
    doc = settings_io.SettingsDoc("x", True, data, b"", False, "\n", 2, True)
    assert list(ownhook.own_hooks_in(data))
    found = doctor.check_taint_sources(str(rig.home), [doctor.Layer("user", "x", doc, None)])
    return " ".join(one.detail for one in found)


def test_doctor_looks_whether_the_hook_gets_the_reads(tmp_path: Path) -> None:
    on = Rig(tmp_path / "on")
    off = Rig(tmp_path / "off", "")
    with_read, without = (
        post_matcher_for(load_policy(str(one.policy), home=str(tmp_path))) for one in (on, off)
    )
    assert matcher(on, with_read) == matcher(off, without) == ""
    assert "does not contain Read: no document is scanned" in matcher(on, without)
    assert "it still contains Read although content_scan is off" in matcher(off, with_read)
    assert "it is not the one taint.sources gives" in matcher(on, "Read|Other")


def test_the_home_page_reminds_and_judges_as_before(rig: Rig) -> None:
    def look(scan: str) -> list[dict[str, Any]]:
        return home._scan_notes(str(rig.home), scan, None, [])

    assert look("off") == look("-") == look("idle") == look("running") == []
    [note] = look("unavailable:model-missing")
    assert (note["code"], note["why"]) == (
        "scan-unavailable",
        "the model files are not on this computer",
    )
    write_log(rig.home, [entry(NOT_SCANNED, "low-memory")] * 3 + [entry(FOUND)])
    assert look("idle") == [
        {"code": "scan-missed", "count": 3, "due": 4, "days": 7, "command": "boundkeep doctor"}
    ]
    assert look("off") == []


def test_the_page_has_words_for_all_of_it(repo_root: Path) -> None:
    table = json.loads(
        (repo_root / "src/boundkeep/web/static/text.json").read_text(encoding="utf-8")
    )
    for key in (
        "n-scan-no-hook",
        "n-scan-unavailable",
        "n-scan-missed",
        "e-scan",
        "scan-hint",
        "d-scan-result",
    ):
        assert set(table["texts"][key]) == {"en", "zh"}
    known = {phrase["en"] for phrase in table["phrases"]}
    from boundkeep.scan.client import UNAVAILABLE

    assert {doctor.scan_words(code) for code in UNAVAILABLE} <= known
