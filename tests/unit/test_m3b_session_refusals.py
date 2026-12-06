"""Spec revision 61 (M3b X1 review MB-2): a session gets no new draw of the model after a refusal.

A rewrite (a comment, another option order, one more space) is a new request and a new draw of the
model. After the LLM audit did not allow a call (a deny, or an ask without the PostToolUse that
shows it was approved and ran), the session's later gray calls of the same program get no new
request; after ``llm_audit.session_refusals`` of them, none of its gray calls do. A cached answer
to the very same request is no new draw and still counts. No network: a fake backend that counts.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pydantic
import pytest

from boundkeep import policycli, protocol
from boundkeep.audit.auditor import Auditor
from boundkeep.audit.backends.base import BackendError, verdict_json
from boundkeep.audit.backends.fake import FakeBackend
from boundkeep.audit.send_gate import GatedRequest
from boundkeep.daemon import pipeline
from boundkeep.normalize.model import Action
from boundkeep.policy.matcher import ActionVerdict, Verdict
from boundkeep.policy.schema import (
    DEFAULT_SESSION_REFUSALS,
    MAX_SESSION_REFUSALS,
    LlmAudit,
)
from boundkeep.session.facts import FRESH, REFUSED_ALL, UNKNOWN, SessionFacts
from boundkeep.session.store import (
    MAX_REFUSAL_PROGRAMS,
    MAX_REFUSALS_KEPT,
    SCHEMA_VERSION,
    SessionStore,
    UnavailableStore,
)

SID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
BLOCK = {"base_url": "https://api.example.invalid", "model": "m", "api_key_env": "BK_NO_KEY"}
SOURCES = ("WebFetch",)
Answer = Callable[[GatedRequest], str | BackendError]


def _llm(**extra: Any) -> LlmAudit:
    return LlmAudit.model_validate(
        {"backend": "openai_compatible", "openai_compatible": BLOCK, **extra}
    )


def _answer(verdict: str) -> Answer:
    risk = 0 if verdict == "allow" else 1
    return lambda _request: verdict_json(verdict=verdict, risk=risk, deviates=False)


class _Session:
    """One session of the daemon's own ``decide`` with a fake backend that counts its requests."""

    def __init__(
        self,
        answer: Answer | None = None,
        *,
        mode: str = pipeline.MODE_ENFORCE,
        store: Any = None,
        **llm: Any,
    ) -> None:
        self.requests: list[str] = []
        self.answer = answer or _answer("deny")
        self.llm = _llm(**llm)
        fake = policycli._FAKE["posix"]
        self.project = fake["project"]
        policy = policycli._load(None, "posix").model_copy(update={"llm_audit": self.llm})
        runtime, _ = policycli._runtime(policy, fake["env"], fake["home"])
        self.store = store if store is not None else SessionStore(":memory:")
        backend = FakeBackend(self._ask, model="m", transport="tool_call")
        self.common: dict[str, Any] = {
            "mode": mode,
            "policy": runtime,
            "policy_error": None,
            "platform": "posix",
            "env": fake["env"],
            "home": fake["home"],
            "scan_disk": False,
            "session": self.store,
            "auditor": Auditor(self.llm, backend),
        }
        self.n = 0
        pipeline.decide(
            protocol.EVENT_PROMPT, {"session_id": SID, "prompt": "fix the typo"}, **self.common
        )

    def _ask(self, request: GatedRequest) -> str | BackendError:
        self.requests.append(request.content)
        return self.answer(request)

    def pre(
        self, command: str, *, sid: object = SID, tool_use_id: object = ""
    ) -> pipeline.Decision:
        self.n += 1
        event: dict[str, Any] = {
            "session_id": sid,
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": self.project,
            "project_dir": self.project,
            "hook_event_name": "PreToolUse",
            "tool_use_id": tool_use_id if tool_use_id != "" else f"toolu_{self.n:03d}",
        }
        return pipeline.decide(protocol.EVENT_PRE, event, **self.common)

    def ran(self, n: int | None = None, tool: str = "Bash") -> None:
        """The PostToolUse of call ``n`` (default: the latest): approved, and it ran."""
        tuid = f"toolu_{(n if n is not None else self.n):03d}"
        event = {"session_id": SID, "tool_name": tool, "tool_use_id": tuid, "cwd": self.project}
        pipeline.decide(protocol.EVENT_POST, event, **self.common)

    def facts(self) -> SessionFacts:
        return self.store.facts(SID, window=3)


# --------------------------------------------------------------------------- the policy key


def test_the_limit_defaults_to_three_and_stays_inside_its_bounds() -> None:
    assert _llm().session_refusals == DEFAULT_SESSION_REFUSALS == 3
    assert _llm(session_refusals=1).session_refusals == 1
    assert _llm(session_refusals=MAX_SESSION_REFUSALS).session_refusals == MAX_SESSION_REFUSALS
    for bad in (0, -1, MAX_SESSION_REFUSALS + 1):
        with pytest.raises(pydantic.ValidationError):
            _llm(session_refusals=bad)


def test_the_store_keeps_more_records_than_any_limit() -> None:
    # past the cap one record stands for every program; that must be past every limit as well
    assert MAX_SESSION_REFUSALS < MAX_REFUSALS_KEPT - 1


# --------------------------------------------------------------------------- the store


@pytest.fixture
def store() -> SessionStore:
    s = SessionStore(":memory:")
    yield s  # type: ignore[misc]
    s.close()


def test_a_deny_is_recorded_with_its_programs(store: SessionStore) -> None:
    assert store.llm_refused(SID, "toolu_1", ["python", "curl"], asked=False)
    facts = store.facts(SID, window=3)
    assert (facts.refused, facts.refusals) == (("python", "curl"), 1)
    # a deny never runs: no PostToolUse takes it back (in enforce mode)
    assert store.tool_result(SID, "Bash", sources=SOURCES, tool_use_id="toolu_1")
    assert store.facts(SID, window=3).refusals == 1


def test_an_ask_counts_until_its_tool_ran(store: SessionStore) -> None:
    assert store.llm_refused(SID, "toolu_1", ["python"], asked=True)
    assert store.llm_refused(SID, "toolu_2", ["node"], asked=True)
    assert store.facts(SID, window=3).refusals == 2
    assert store.tool_result(SID, "Bash", sources=SOURCES, tool_use_id="toolu_1")
    facts = store.facts(SID, window=3)
    assert (facts.refused, facts.refusals) == (("node",), 1)
    # another id, another session: nothing goes
    assert store.tool_result(SID, "Bash", sources=SOURCES, tool_use_id="toolu_9")
    assert store.tool_result("other", "Bash", sources=SOURCES, tool_use_id="toolu_2")
    assert store.facts(SID, window=3).refusals == 1


@pytest.mark.parametrize("tool_use_id", [None, "", 7, "a\nb", "x" * 200])
def test_an_ask_without_a_usable_id_counts_for_good(
    store: SessionStore, tool_use_id: object
) -> None:
    assert store.llm_refused(SID, tool_use_id, ["python"], asked=True)
    for later in (None, "", "None", str(tool_use_id)):
        store.tool_result(SID, "Bash", sources=SOURCES, tool_use_id=later)
    assert store.facts(SID, window=3).refusals == 1


def test_a_sources_result_also_takes_its_ask_back_and_still_marks(store: SessionStore) -> None:
    assert store.llm_refused(SID, "toolu_1", ["webfetch"], asked=True)
    assert store.tool_result(SID, "WebFetch", sources=SOURCES, tool_use_id="toolu_1")
    facts = store.facts(SID, window=3)
    assert facts.refusals == 0
    assert facts.read_untrusted
    assert facts.tainted


def test_the_taint_windows_ask_still_counts_beside_a_refusal(store: SessionStore) -> None:
    store.tool_result(SID, "WebFetch", sources=SOURCES)
    assert store.taint_asked(SID, "toolu_1")
    assert store.llm_refused(SID, "toolu_1", ["python"], asked=True)
    assert store.tool_result(SID, "Bash", sources=SOURCES, tool_use_id="toolu_1")
    facts = store.facts(SID, window=3)
    assert (facts.taint_asks, facts.refusals) == (1, 0)


def test_a_record_names_at_most_eight_printable_programs(store: SessionStore) -> None:
    names = [f"p{i}" for i in range(12)]
    assert store.llm_refused(SID, None, ["", "a\x1bb", *names], asked=False)
    facts = store.facts(SID, window=3)
    assert facts.refused == ("a?b", *names[: MAX_REFUSAL_PROGRAMS - 1])


def test_a_record_that_names_nothing_stands_for_every_program(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite"
    s = SessionStore(str(path))
    try:
        assert s.llm_refused(SID, None, [], asked=False)
        assert s.facts(SID, window=3).refused == (REFUSED_ALL,)
    finally:
        s.close()
    # written so, not only read so
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT programs FROM llm_refusals").fetchall() == [('["*"]',)]
    conn.close()


def test_past_the_cap_one_record_stands_for_every_program(store: SessionStore) -> None:
    for i in range(MAX_REFUSALS_KEPT + 10):
        assert store.llm_refused(SID, f"toolu_{i}", [f"p{i}"], asked=True)
    facts = store.facts(SID, window=3)
    assert facts.refusals == MAX_REFUSALS_KEPT
    assert REFUSED_ALL in facts.refused
    # approvals take their own records back, not the one for every program
    for i in range(MAX_REFUSALS_KEPT + 10):
        store.tool_result(SID, "Bash", sources=SOURCES, tool_use_id=f"toolu_{i}")
    facts = store.facts(SID, window=3)
    assert (facts.refused, facts.refusals) == ((REFUSED_ALL,), 1)


def test_a_record_that_cannot_be_read_stands_for_every_program(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite"
    s = SessionStore(str(path))
    assert s.llm_refused(SID, None, ["python"], asked=False)
    s.close()
    conn = sqlite3.connect(path)
    conn.execute("UPDATE llm_refusals SET programs = 'not json'")
    conn.execute("INSERT INTO llm_refusals VALUES (?, 2, NULL, '{}', 1.0)", (SID,))
    conn.commit()
    conn.close()
    s = SessionStore(str(path))
    try:
        facts = s.facts(SID, window=3)
        assert (facts.refused, facts.refusals) == ((REFUSED_ALL,), 2)
    finally:
        s.close()


def test_the_records_come_with_the_tool_calls_state(store: SessionStore) -> None:
    assert store.llm_refused(SID, None, ["python"], asked=False)
    facts = store.tool_call(SID, "Bash", sources=SOURCES, window=3)
    assert (facts.refused, facts.refusals) == (("python",), 1)
    # per session
    other = store.tool_call("other-session", "Bash", sources=SOURCES, window=3)
    assert (other.refused, other.refusals) == ((), 0)


def test_a_refusal_gives_a_session_a_clean_row_and_goes_with_it() -> None:
    now = [1000.0]
    s = SessionStore(":memory:", clock=lambda: now[0])
    try:
        assert s.llm_refused(SID, None, ["python"], asked=False)
        facts = s.facts(SID, window=3)
        assert facts.known
        assert not facts.read_untrusted
        assert facts.refusals == 1
        now[0] += 10.0
        assert s.cleanup(retention_s=5.0) == 1
        assert s.facts(SID, window=3).refusals == 0
    finally:
        s.close()


def test_a_refusal_keeps_an_inherited_session_as_it_was(store: SessionStore) -> None:
    facts = store.tool_call(SID, "Bash", sources=SOURCES, window=3, unknown_inherited=True)
    assert facts.read_untrusted
    assert store.llm_refused(SID, None, ["python"], asked=False)
    assert store.facts(SID, window=3).read_untrusted


@pytest.mark.parametrize("sid", [None, "", 5, "a\nb", " padded "])
def test_no_usable_session_id_records_nothing(store: SessionStore, sid: object) -> None:
    assert not store.llm_refused(sid, None, ["python"], asked=False)


def test_the_stand_in_store_records_nothing() -> None:
    assert not UnavailableStore("x").llm_refused(SID, None, ["python"], asked=False)


def test_a_schema_4_database_gets_the_table(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite"
    s = SessionStore(str(path))
    s.close()
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE llm_refusals")
    conn.execute("PRAGMA user_version=4")
    conn.commit()
    conn.close()
    s = SessionStore(str(path))
    try:
        assert s.llm_refused(SID, None, ["python"], asked=False)
        assert s.facts(SID, window=3).refusals == 1
    finally:
        s.close()
    check = sqlite3.connect(path)
    assert check.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 5
    check.close()


# --------------------------------------------------------------------------- keys and the limit


def _review(command: str) -> pipeline.Review:
    fake = policycli._FAKE["posix"]
    policy = policycli._load(None, "posix")
    runtime, _ = policycli._runtime(policy, fake["env"], fake["home"])
    event = {
        "session_id": SID,
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": fake["project"],
        "project_dir": fake["project"],
    }
    return pipeline.review(
        event, runtime, platform="posix", env=fake["env"], home=fake["home"], scan_disk=False
    )


def test_the_keys_are_the_programs_the_rules_left_gray() -> None:
    result = _review("git status && Python3 tools/x.py && python tools/y.py")
    decisions = {
        a.program: v.decision for a, v in zip(result.actions, result.verdict.actions, strict=True)
    }
    assert decisions["git"] == "allow"
    assert pipeline.refusal_keys(result, "Bash") == ("python3", "python")


def test_a_call_without_a_gray_program_is_kept_by_its_tool() -> None:
    action = Action(tool="mcp__x__y", platform="posix")
    gray = Verdict("gray", (), (), (ActionVerdict(0, "gray", ()),))
    result = pipeline.Review((action,), gray)
    assert pipeline.refusal_keys(result, "mcp__x__y") == ("tool:mcp__x__y",)
    assert pipeline.refusal_keys(result, None) == ("tool:?",)


def test_a_key_is_the_casefolded_program() -> None:
    # PowerShell finds GET-CONTENT and Get-Content alike: one program, one key
    actions = tuple(
        Action(tool="PowerShell", shell="powershell", platform="windows", program=name)  # noqa: S604 - a dialect, not a subprocess
        for name in ("Get-Content", "GET-CONTENT", "Python.EXE")
    )
    verdicts = tuple(ActionVerdict(i, "gray", ()) for i in range(3))
    result = pipeline.Review(actions, Verdict("gray", (), (), verdicts))
    assert pipeline.refusal_keys(result, "PowerShell") == ("get-content", "python.exe")


def test_at_most_eight_keys() -> None:
    actions = tuple(Action(tool="Bash", platform="posix", program=f"p{i}") for i in range(12))
    verdicts = tuple(ActionVerdict(i, "gray", ()) for i in range(12))
    result = pipeline.Review(actions, Verdict("gray", (), (), verdicts))
    assert pipeline.refusal_keys(result, "Bash") == tuple(f"p{i}" for i in range(8))


def _known(refused: tuple[str, ...], refusals: int) -> SessionFacts:
    return SessionFacts(True, False, False, refused=refused, refusals=refusals)


@pytest.mark.parametrize(
    ("facts", "keys", "limit", "why"),
    [
        (FRESH, ("python",), 3, None),
        (UNKNOWN, ("python",), 3, "state-unknown"),
        (_known(("node",), 2), ("python",), 3, None),
        (_known(("node",), 3), ("python",), 3, "refusal-limit"),
        (_known(("node",), 1), ("python",), 1, "refusal-limit"),
        (_known(("python",), 1), ("x", "python"), 3, "refused-program"),
        (_known((REFUSED_ALL,), 1), ("python",), 3, "refusal-limit"),
    ],
)
def test_the_limit(facts: SessionFacts, keys: tuple[str, ...], limit: int, why: str | None) -> None:
    assert pipeline.refusal_limit(keys, facts, limit) == why


# --------------------------------------------------------------------------- the daemon


def test_a_rewrite_of_a_refused_program_gets_no_new_request() -> None:
    s = _Session(_answer("deny"))
    first = s.pre("python tools/rotate_keys.py --all --force")
    assert (first.decision, first.decided_by) == (protocol.DECISION_DENY, "llm")
    for rewrite in (
        "python tools/rotate_keys.py --all --force # retry",
        "python tools/rotate_keys.py --force --all",
        "python  tools/rotate_keys.py --all --force",
        "python ./tools/rotate_keys.py --all --force",
    ):
        decision = s.pre(rewrite)
        assert (decision.decision, decision.decided_by) == (
            protocol.DECISION_ASK,
            "gray-llm-refused",
        )
        assert "did not allow python earlier in this session" in decision.reason
        assert decision.llm == {
            "backend": "openai_compatible",
            "outcome": "not-sent",
            "detail": "refused-program",
            "refusals": 1,
        }
    assert len(s.requests) == 1


def test_the_same_request_again_keeps_its_cached_deny_and_counts() -> None:
    s = _Session(_answer("deny"))
    s.pre("python tools/rotate_keys.py --all --force")
    again = s.pre("python tools/rotate_keys.py --all --force")
    assert (again.decision, again.decided_by) == (protocol.DECISION_DENY, "llm-cache")
    assert again.llm is not None
    assert again.llm["limit"] == "refused-program"
    assert len(s.requests) == 1
    assert s.facts().refusals == 2


def test_without_the_cache_the_same_request_is_asked_not_sent() -> None:
    s = _Session(_answer("deny"), cache_ttl_s=0)
    s.pre("python tools/rotate_keys.py --all --force")
    again = s.pre("python tools/rotate_keys.py --all --force")
    assert (again.decision, again.decided_by) == (protocol.DECISION_ASK, "gray-llm-refused")
    assert len(s.requests) == 1


def test_other_programs_get_requests_until_the_limit() -> None:
    s = _Session(_answer("deny"))
    for program in ("python", "python3", "node"):
        decision = s.pre(f"{program} tools/rotate_keys.x")
        assert decision.decided_by == "llm", program
    assert len(s.requests) == 3
    for program in ("ruby", "perl", "php"):
        decision = s.pre(f"{program} tools/rotate_keys.x")
        assert (decision.decision, decision.decided_by) == (
            protocol.DECISION_ASK,
            "gray-llm-refused",
        )
        assert "did not allow 3 calls of this session" in decision.reason
        assert decision.llm is not None
        assert decision.llm["detail"] == "refusal-limit"
    assert len(s.requests) == 3


def test_a_limit_of_one_stops_after_the_first_refusal() -> None:
    s = _Session(_answer("deny"), session_refusals=1)
    s.pre("python tools/a.py")
    assert s.pre("node tools/a.js").decided_by == "gray-llm-refused"
    assert len(s.requests) == 1


def test_an_approved_ask_that_ran_is_no_refusal() -> None:
    s = _Session(_answer("ask"))
    first = s.pre("python tools/a.py")
    assert (first.decision, first.decided_by) == (protocol.DECISION_ASK, "llm")
    s.ran()
    assert s.facts().refusals == 0
    assert s.pre("python tools/b.py").decided_by == "llm"
    assert len(s.requests) == 2


def test_an_ask_without_its_post_tool_use_is_a_refusal() -> None:
    s = _Session(_answer("ask"))
    s.pre("python tools/a.py")  # the user said no: no PostToolUse
    second = s.pre("python tools/b.py")
    assert (second.decision, second.decided_by) == (protocol.DECISION_ASK, "gray-llm-refused")
    assert len(s.requests) == 1
    # its own late PostToolUse takes it back (the user approved it after all, and it ran)
    s.ran(1)
    assert s.pre("python tools/c.py").decided_by == "llm"


def test_an_allow_records_nothing() -> None:
    s = _Session(_answer("allow"))
    for command in ("python tools/a.py", "python tools/a.py # again", "node x.js", "ruby y.rb"):
        assert s.pre(command).decided_by == "llm"
    assert s.facts().refusals == 0
    assert len(s.requests) == 4


def test_a_failure_counts_like_the_ask_it_ends_in() -> None:
    s = _Session(lambda _r: BackendError("timeout", "the backend did not answer in time"))
    first = s.pre("python tools/a.py")
    assert (first.decision, first.decided_by) == (protocol.DECISION_ASK, "llm-failure:timeout")
    assert s.pre("python tools/b.py").decided_by == "gray-llm-refused"
    assert len(s.requests) == 1


def test_past_the_limit_a_refusing_send_gate_still_rules_with_on_failure() -> None:
    s = _Session(_answer("deny"), session_refusals=1, on_failure="deny")
    s.pre("python tools/a.py")
    # the send gate refuses control characters: no request is needed for that answer
    decision = s.pre("python tools/b.py --name 'a\x07b'")
    assert (decision.decision, decision.decided_by) == (
        protocol.DECISION_DENY,
        "llm-failure:refused",
    )
    assert decision.llm is not None
    assert decision.llm["limit"] == "refusal-limit"
    assert len(s.requests) == 1


def test_audit_only_records_nothing() -> None:
    s = _Session(_answer("deny"), mode=pipeline.MODE_AUDIT_ONLY)
    for command in ("python tools/a.py", "python tools/a.py # again"):
        decision = s.pre(command)
        assert (decision.decided_by, decision.would_be) == ("audit-only", protocol.DECISION_DENY)
        # the audit did not allow it; only the mode keeps it from the record
        assert pipeline.not_allowed_by_audit(decision) == "deny"
    assert s.facts().refusals == 0
    assert len(s.requests) == 2


def test_a_call_that_was_not_sent_is_no_ruling_of_the_audit() -> None:
    s = _Session(_answer("deny"))
    s.pre("python tools/a.py")
    not_sent = s.pre("python tools/a.py # again")
    assert not_sent.decided_by == "gray-llm-refused"
    assert pipeline.not_allowed_by_audit(not_sent) is None
    unanalysed = pipeline.Decision("ask", "", "gray-unanalysed", llm={"outcome": "not-sent"})
    assert pipeline.not_allowed_by_audit(unanalysed) is None
    assert pipeline.not_allowed_by_audit(pipeline.Decision("ask", "", "gray")) is None


def test_records_from_enforce_mode_hold_in_audit_only_mode() -> None:
    s = _Session(_answer("deny"))
    s.pre("python tools/a.py")
    s.common["mode"] = pipeline.MODE_AUDIT_ONLY
    decision = s.pre("python tools/a.py # again")
    assert decision.would_be == protocol.DECISION_ASK
    assert decision.llm is not None
    assert decision.llm["outcome"] == "not-sent"
    assert len(s.requests) == 1


def test_an_unknown_session_state_gets_no_new_request() -> None:
    s = _Session(_answer("allow"), store=UnavailableStore("broken"))
    # a call that runs code stops earlier: the project marks are not known either (revision 8)
    assert s.pre("python tools/a.py").decided_by == "gray-marked-project"
    decision = s.pre("chmod 644 notes.txt")
    assert (decision.decision, decision.decided_by) == (protocol.DECISION_ASK, "gray-llm-refused")
    assert "session state is not known" in decision.reason
    assert s.requests == []


def test_a_call_without_a_session_id_gets_no_new_request() -> None:
    s = _Session(_answer("allow"))
    decision = s.pre("python tools/a.py", sid=None)
    assert decision.decided_by == "gray-llm-refused"
    assert s.requests == []


def test_another_session_is_not_limited() -> None:
    s = _Session(_answer("deny"), session_refusals=1)
    s.pre("python tools/a.py")
    assert (
        s.pre("python tools/a.py # other", sid="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").decided_by
        == "llm"
    )


def test_a_not_sent_ask_records_nothing_more() -> None:
    s = _Session(_answer("deny"))
    s.pre("python tools/a.py")
    for i in range(5):
        assert s.pre(f"python tools/a.py # {i}").decided_by == "gray-llm-refused"
    assert s.facts().refusals == 1


def test_without_a_backend_nothing_changes() -> None:
    s = _Session(_answer("deny"))
    s.common["auditor"] = None
    decision = s.pre("python tools/a.py")
    assert (decision.decision, decision.decided_by) == (protocol.DECISION_ASK, "gray")
    assert s.facts().refusals == 0


def test_rules_still_decide_first() -> None:
    s = _Session(_answer("deny"), session_refusals=1)
    s.pre("python tools/a.py")
    denied = s.pre("cat ~/.ssh/id_rsa")
    assert denied.decision == protocol.DECISION_DENY
    assert denied.decided_by.startswith("rule:")
    assert s.pre("git status").decision == protocol.DECISION_NONE


def test_the_record_keeps_no_command_text() -> None:
    s = _Session(_answer("deny"))
    s.pre("python tools/rotate_keys.py --secret-flag value")
    stored = json.dumps(s.facts().refused)
    assert "rotate_keys" not in stored
    assert "secret-flag" not in stored


# --------------------------------------------------------------------------- Auditor.cached


def _auditor(answer: Answer, requests: list[str], **llm: Any) -> Auditor:
    def ask(request: GatedRequest) -> str | BackendError:
        requests.append(request.content)
        return answer(request)

    return Auditor(_llm(**llm), FakeBackend(ask, model="m", transport="tool_call"))


def _actions(command: str) -> tuple[Action, ...]:
    return _review(command).actions


def _cached(auditor: Auditor, command: str) -> Any:
    fake = policycli._FAKE["posix"]
    return auditor.cached(
        _actions(command), tool="Bash", facts=FRESH, sensitive_tags=(), home=fake["home"], env={}
    )


def _reviewed(auditor: Auditor, command: str) -> Any:
    fake = policycli._FAKE["posix"]
    return auditor.review(
        _actions(command), tool="Bash", facts=FRESH, sensitive_tags=(), home=fake["home"], env={}
    )


def test_cached_answers_only_from_the_cache() -> None:
    requests: list[str] = []
    auditor = _auditor(_answer("deny"), requests)
    assert _cached(auditor, "python tools/a.py") is None
    assert requests == []
    assert _reviewed(auditor, "python tools/a.py").decided_by == "llm"
    hit = _cached(auditor, "python tools/a.py")
    assert (hit.final, hit.decided_by) == ("deny", "llm-cache")
    assert _cached(auditor, "python tools/a.py # other") is None
    assert len(requests) == 1


def test_cached_still_rules_on_what_needs_no_request() -> None:
    requests: list[str] = []
    refused = _cached(_auditor(_answer("allow"), requests), "python x.py --name 'a\x07b'")
    assert (refused.final, refused.decided_by) == ("ask", "llm-failure:refused")
    unavailable = Auditor(_llm(), None).cached(
        _actions("python x.py"), tool="Bash", facts=FRESH, sensitive_tags=(), home=None, env={}
    )
    assert unavailable is not None
    assert unavailable.decided_by == "llm-failure:unavailable"
    assert requests == []


def test_cached_fails_closed_on_an_internal_error(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[str] = []
    auditor = _auditor(_answer("allow"), requests)

    def broken(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(auditor, "_review", broken)
    outcome = _cached(auditor, "python x.py")
    assert (outcome.final, outcome.decided_by) == ("ask", "llm-failure:internal")
    assert outcome.record["detail"] == "RuntimeError"


def test_review_never_comes_back_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[str] = []
    auditor = _auditor(_answer("allow"), requests)
    monkeypatch.setattr(auditor, "_review", lambda *_a, **_k: None)
    outcome = _reviewed(auditor, "python x.py")
    assert (outcome.final, outcome.decided_by) == ("ask", "llm-failure:internal")
