"""The policy editor of the web console (spec revision 70, §11; threat model P1 to P7, C7)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")

from boundkeep.compiler import command, writer
from boundkeep.logstore import AuditLog
from boundkeep.policy import load_policy
from boundkeep.web import editor as web_editor
from tests.helpers.console import Rig, as_json
from tests.unit.test_m6_web_gate import Page

SMALL = (
    "version: 1\nmode: enforce\nrules:\n  - id: ask-x\n    match: {program: [xprog]}\n"
    "    action: ask\n    reason: 'r'\ntests:\n"
    "  - {tool: Bash, input: {command: 'xprog'}, expect: ask}\n"
    "  - {tool: Bash, input: {command: 'curl https://b.example'}, expect: gray}\n"
)
DENY = (
    "proposal: 1\nsummary: no curl\nimpact: less\nrules:\n  - id: no-curl\n"
    "    match: {program: [curl]}\n    action: deny\n    reason: 'no'\n"
    "tests:\n  - {tool: Bash, input: {command: 'curl https://a.example'}, expect: deny}\n"
)
ALLOW = (
    "proposal: 1\nsummary: let me\nimpact: fewer questions\nrules:\n  - id: allow-status\n"
    "    tool: [Bash]\n    match: {program: [git], subcommand: [status]}\n    action: allow\n"
    "tests:\n"
    + "".join(
        f"  - {{tool: Bash, input: {{command: 'git {sub}'}}, expect: {verdict}}}\n"
        for sub, verdict in (
            ("status", "allow"),
            ("status -s", "allow"),
            ("status --short", "allow"),
            ("log", "gray"),
            ("diff", "gray"),
            ("show", "gray"),
        )
    )
)


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    made = Rig(tmp_path / "home", monkeypatch, policy=SMALL)
    monkeypatch.setattr(command, "_ps_ready", lambda: False)
    made.editor._dataset_root = tmp_path / "no-dataset"
    made.start()
    return made


@pytest.fixture
def page(rig: Rig) -> Page:
    return Page(rig).unlock()


def check(page: Page, text: str = DENY, **more: Any) -> dict[str, Any]:
    answer = page.post("/api/control/policy/check", {"text": text, **more})
    assert answer.status_code == 200, answer.text
    return as_json(answer)


def write(page: Page, report: dict[str, Any], etag: str | None = None) -> Any:
    value = etag if etag is not None else report["etag"]
    return page.post("/api/control/policy/write", {"plan": report["plan"]}, if_match=f'"{value}"')


def outcome(page: Page, made: dict[str, Any]) -> dict[str, Any]:
    return as_json(page.get(f"/api/control/codes/{made['id']}"))


def rules(rig: Rig) -> list[str]:
    return [rule.id for rule in load_policy(str(rig.policy)).rules]


# --------------------------------------------------------------------------- reading


def test_the_policy_as_it_is(page: Page) -> None:
    now = as_json(page.get("/api/control/policy"))
    assert now["text"] == SMALL
    assert now["etag"] == writer.sha256(SMALL.encode())
    assert (now["mode"], now["tests"], now["undo"]) == ("enforce", 2, None)
    assert now["rules"] == [
        {
            "id": "ask-x",
            "action": "ask",
            "reason": "r",
            "tool": [],
            "platform": [],
            "match": {"program": ["xprog"]},
        }
    ]


def test_reading_needs_no_unlock_and_checking_does(rig: Rig) -> None:
    locked = Page(rig)
    assert locked.get("/api/control/policy").status_code == 200
    assert locked.post("/api/control/policy/check", {"text": DENY}).status_code == 403


# --------------------------------------------------------------------------- writing


def test_a_rule_is_written_after_its_own_code(rig: Rig, page: Page) -> None:
    report = check(page)
    assert (report["refused"], report["allow_rules"]) == (False, [])
    assert "no-curl" in report["rules"]
    assert report["rewritten"][0]["new"] == "deny"
    made = as_json(write(page, report))
    said = "\n".join(rig.terminal[-14:])
    for part in ("id: no-curl", "program", "curl", "action: deny"):  # the rule itself
        assert part in said
    assert made["code"] not in said
    assert rules(rig) == ["ask-x"]
    rig.type(made["code"])
    assert outcome(page, made)["result"]["written"] is True
    assert rules(rig) == ["ask-x", "no-curl"]
    (entry,) = writer.read_history()
    assert (entry.source, entry.rules) == ("the web console", ("no-curl",))
    assert [r["action"] for r in rig.records("policy")] == ["apply-intent", "apply"]


def test_an_allow_rule_is_pointed_out_on_the_page_and_in_the_terminal(rig: Rig, page: Page) -> None:
    report = check(page, ALLOW)
    assert not report["refused"], report["findings"]
    assert report["allow_rules"] == ["allow-status"]
    write(page, report)
    assert any("allow-status: ALLOWED from now on" in text for text in rig.terminal)
    assert "subcommand" in "\n".join(rig.terminal)  # and what it matches


def test_a_rule_about_a_word_that_only_looks_right_is_pointed_out(rig: Rig, page: Page) -> None:
    """It would be written, and curl would go on running (X1 review of M6, MC-4)."""
    write(page, check(page, DENY.replace("[curl]", "[cu\u0433l]").replace("'curl ", "'cu\u0433l ")))
    assert any("LOOK TWICE" in line and "U+0433" in line for line in rig.terminal)
    rig.terminal.clear()
    write(page, check(page))
    assert not any("LOOK TWICE" in line for line in rig.terminal)


def test_every_write_needs_a_code_of_its_own(rig: Rig, page: Page) -> None:
    made = as_json(write(page, check(page)))
    rig.type(made["code"])
    second = as_json(write(page, check(page, ALLOW)))
    rig.type(made["code"])
    assert rules(rig) == ["ask-x", "no-curl"]
    rig.type(second["code"])
    assert rules(rig) == ["ask-x", "no-curl", "allow-status"]


def test_a_code_writes_once(rig: Rig, page: Page) -> None:
    report = check(page)
    made = as_json(write(page, report))
    rig.type(made["code"])
    rig.type(made["code"])
    assert rules(rig) == ["ask-x", "no-curl"]
    assert write(page, report).status_code == 409  # nor can the plan be used again


def test_only_the_last_thing_that_was_checked_can_be_written(
    rig: Rig, page: Page, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = check(page)
    second = check(page, ALLOW)
    assert write(page, first).status_code == 409
    assert write(page, {**second, "plan": "0" * 32}).status_code == 409
    monkeypatch.setattr(web_editor, "PLAN_S", -1.0)
    assert write(page, second).status_code == 409  # and not for ever
    assert rules(rig) == ["ask-x"]


def test_the_unlock_code_does_not_write(rig: Rig, page: Page) -> None:
    write(page, check(page))
    unlock = as_json(page.post("/api/control/unlock"))
    rig.type(unlock["code"])
    assert rules(rig) == ["ask-x"]


def test_a_code_that_expires_can_be_asked_for_again(rig: Rig, page: Page) -> None:
    report = check(page)
    write(page, report)
    made = as_json(write(page, report))
    rig.type(made["code"])
    assert rules(rig) == ["ask-x", "no-curl"]


@pytest.mark.parametrize("when", ["before the code", "before it is typed"])
def test_a_policy_that_changed_meanwhile_is_not_overwritten(
    rig: Rig, page: Page, when: str
) -> None:
    report = check(page)
    changed = SMALL.replace("ask-x", "ask-changed")
    if when == "before the code":
        rig.policy.write_text(changed, encoding="utf-8", newline="\n")
        answer = write(page, report)
        assert answer.status_code == 412
    else:
        made = as_json(write(page, report))
        rig.policy.write_text(changed, encoding="utf-8", newline="\n")
        rig.type(made["code"])
        status = outcome(page, made)
        assert (status["state"], "changed" in status["detail"]) == ("failed", True)
    assert rig.policy.read_text("utf-8") == changed


@pytest.mark.parametrize("etag", ["", "x", "0" * 64])
def test_the_etag_must_be_the_one_shown(page: Page, etag: str) -> None:
    assert write(page, check(page), etag).status_code == 412


def test_without_if_match_nothing_is_written(page: Page) -> None:
    report = check(page)
    answer = page.post("/api/control/policy/write", {"plan": report["plan"]})
    assert answer.status_code == 412


def test_a_lock_between_the_code_and_the_typing_stops_the_write(rig: Rig, page: Page) -> None:
    made = as_json(write(page, check(page)))
    rig.send("pre", rig.call("mcp__playwright__click", {}))
    rig.type(made["code"])
    assert rules(rig) == ["ask-x"]
    assert outcome(page, made)["state"] == "failed"


def test_a_lock_at_the_last_moment_stops_the_write(
    rig: Rig, page: Page, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P6: after the backup and the new text are made, right before the file is replaced."""
    made = as_json(write(page, check(page)))
    real = writer.replace_policy

    def late(*args: Any, **kwargs: Any) -> None:
        rig.send("pre", rig.call("mcp__playwright__click", {}))
        real(*args, **kwargs)

    monkeypatch.setattr(writer, "replace_policy", late)
    rig.type(made["code"])
    assert rules(rig) == ["ask-x"]
    assert writer.read_history() == []


@pytest.mark.parametrize("why", ["daemon", "terminal tool", "log"])
def test_other_reasons_not_to_write(
    rig: Rig, page: Page, why: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = as_json(write(page, check(page)))
    if why == "daemon":
        rig.reachable = False
    elif why == "terminal tool":
        rig.send("pre", rig.call("mcp__terminal__run_in_terminal", {}))
    else:
        monkeypatch.setattr(AuditLog, "append", lambda *_a: False)
    rig.type(made["code"])
    assert rules(rig) == ["ask-x"]
    assert outcome(page, made)["state"] == "failed"


# --------------------------------------------------------------------------- what is refused


@pytest.mark.parametrize(
    ("key", "line"),
    [
        ("mode", "mode: audit-only"),
        ("defaults", "defaults: {emit_allow: true}"),
        ("trusted_projects", "trusted_projects: [~/x]"),
        ("taint", "taint: {window: 1}"),
        ("llm_audit", "llm_audit: {backend: none}"),
        ("mcp_read_only", "mcp_read_only: [mcp__x__y]"),
        ("web_console", "web_console: {lock_tools: []}"),
    ],
)
def test_nothing_but_rules_and_tests(page: Page, key: str, line: str) -> None:
    answer = page.post("/api/control/policy/check", {"text": DENY + line + "\n"})
    assert answer.status_code == 409
    assert key in as_json(answer)["error"]


@pytest.mark.parametrize(
    "text",
    [
        DENY.replace("no-curl", "ask-x"),
        DENY.replace("no-curl", "protect-guard-code"),
        ALLOW.replace("[git], subcommand: [status]", "[python]"),
    ],
)
def test_a_refused_proposal_gets_no_plan(page: Page, text: str) -> None:
    report = check(page, text)
    assert (report["refused"], report["plan"]) == (True, None)
    assert report["findings"][0]["level"] == "refuse"


def test_text_that_is_not_a_proposal(page: Page) -> None:
    for text in ("", "x", "- 1", "a: &a [*a]", "x" * 200_000):
        answer = page.post("/api/control/policy/check", {"text": text})
        assert answer.status_code in (400, 409), text[:20]


def test_a_source_of_the_pages_making_is_not_believed(rig: Rig, page: Page) -> None:
    report = check(page, answer="x\nmode: audit-only", source="mine\nmode: audit-only")
    made = as_json(write(page, report))
    rig.type(made["code"])
    assert load_policy(str(rig.policy)).mode == "enforce"
    assert writer.read_history()[0].source == "the web console"


# --------------------------------------------------------------------------- undo


def test_undo_shows_what_loosens_and_needs_a_code(rig: Rig, page: Page) -> None:
    rig.type(as_json(write(page, check(page)))["code"])
    now = as_json(page.get("/api/control/policy"))
    assert now["undo"]["rules"] == ["no-curl"]
    plan = as_json(page.post("/api/control/policy/undo"))
    assert plan["looser_tests"] == 2  # the new test and the one whose expectation it raised
    assert plan["looser_tests_shown"][0]["old"] == "deny"
    made = as_json(write(page, plan))
    said = "\n".join(rig.terminal[-12:])
    assert "looser verdict" in said
    # the whole rule, and that it was one that stopped something (X1 review of M6, MC-7)
    assert "id: no-curl" in said
    assert "action: deny" in said
    assert "no-curl: stopped or asked about something until now" in said
    assert (plan["guards"], "program" in plan["rules_text"]) == (["no-curl"], True)
    rig.type(made["code"])
    assert rig.policy.read_text("utf-8") == SMALL
    assert [r["action"] for r in rig.records("policy")][-2:] == ["undo-intent", "undo"]


def test_undo_of_a_file_changed_since_is_for_the_terminal(rig: Rig, page: Page) -> None:
    rig.type(as_json(write(page, check(page)))["code"])
    with rig.policy.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("# mine\n")
    assert as_json(page.get("/api/control/policy"))["undo"]["changed_since"] is True
    answer = page.post("/api/control/policy/undo")
    assert answer.status_code == 409
    assert "terminal" in as_json(answer)["error"]


def test_nothing_to_undo(page: Page) -> None:
    assert page.post("/api/control/policy/undo").status_code == 409


# --------------------------------------------------------------------------- one sentence


class _Backend:
    name, model, host = "openai_compatible", "m‮1", "llm.example"

    def __init__(self) -> None:
        self.asked: list[Any] = []

    def propose(self, request: Any, *, deadline: float) -> Any:
        from types import SimpleNamespace

        self.asked.append(request)
        data = {
            "proposal": 1,
            "summary": "s",
            "impact": "i",
            "rules": [
                {
                    "id": "no-curl",
                    "match": {"program": ["curl"]},
                    "action": "deny",
                    "reason": "no",
                }
            ],
            "tests": [
                {"tool": "Bash", "input": {"command": "curl https://a.example"}, "expect": "deny"}
            ],
        }
        return SimpleNamespace(data=data, usage=SimpleNamespace(as_record=lambda: {"total": 5}))


def test_a_sentence_is_shown_before_it_is_sent(
    rig: Rig, page: Page, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = _Backend()
    monkeypatch.setattr(web_editor, "build_proposer", lambda _llm: (backend, None))
    shown = as_json(page.post("/api/control/policy/preview", {"sentence": "no curl, ever"}))
    assert (shown["host"], shown["model"]) == ("llm.example", "m?1")
    assert "no curl, ever" in shown["request"]
    assert backend.asked == []
    got = as_json(page.post("/api/control/policy/send", {"ident": shown["ident"]}))
    assert len(backend.asked) == 1
    again = page.post("/api/control/policy/send", {"ident": shown["ident"]})
    assert (again.status_code, len(backend.asked)) == (409, 1)
    made = as_json(write(page, check(page, got["text"], answer=got["answer"])))
    rig.type(made["code"])
    assert writer.read_history()[0].source == "the web console, openai_compatible m?1"


def test_a_sentence_with_a_secret_is_not_sent(page: Page, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_editor, "build_proposer", lambda _llm: (_Backend(), None))
    sentence = "use sk-proj-" + "a1B2c3D4" * 4
    answer = page.post("/api/control/policy/preview", {"sentence": sentence})
    assert answer.status_code == 409


def test_without_a_backend_the_page_says_what_to_do(page: Page) -> None:
    answer = page.post("/api/control/policy/preview", {"sentence": "no curl"})
    assert "policy prompt" in as_json(answer)["error"]
