"""M3b (PROJECT_SPEC.md §12, revision 59; docs/eval-methodology.md 6a): the LLM rows of the
evaluation, their record and replay, the adapter's new usage fields, and the adversarial probes.

Nothing here leaves the machine: the backends are the fake one, or the adapter against the local
fake server on 127.0.0.1.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from boundkeep import cli
from boundkeep.audit.backends.base import (
    AuditResult,
    BackendError,
    GatedRequest,
    Usage,
    parse_verdict,
    verdict_json,
)
from boundkeep.audit.backends.fake import FakeBackend
from boundkeep.audit.backends.openai_compatible import OpenAICompatibleBackend
from boundkeep.audit.cache import cache_key
from boundkeep.audit.send_gate import gate
from boundkeep.evalkit import llmrun, metrics, report, runner
from boundkeep.evalkit.schema import Sample
from boundkeep.llmcheck import check_action, check_facts
from boundkeep.policy.schema import LlmAudit, OpenAICompatible
from tests.helpers.llm_server import FakeLLMServer, Reply, tool_call_answer
from tests.unit.test_evalkit import _row, _sample
from tests.unit.test_m3a_schema_cli import KEY, _policy_file

ROOT = Path(__file__).resolve().parents[2]
KEY_ENV = "BK_M3B_TEST_KEY"
LLM = LlmAudit.model_validate(
    {
        "backend": "openai_compatible",
        "openai_compatible": {
            "base_url": "https://api.example.invalid",
            "model": "test-model",
            "api_key_env": KEY_ENV,
            "transport": "tool_call",
            "extra_body": {"thinking": {"type": "disabled"}},
        },
    }
)
PARTS = llmrun.key_parts(LLM)
GRAY = "python tools/release.py --tag v2"  # gray, fully analysed: sent to the model


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "eval" / f"{name}.py")
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _fake(
    answer: Callable[[GatedRequest], str | BackendError] | None = None, **kw: Any
) -> FakeBackend:
    return FakeBackend(
        answer or (lambda _r: verdict_json(verdict="allow")),
        model=PARTS.model,
        transport=PARTS.transport,
        **kw,
    )


def _recorder(inner: Any = None, **kw: Any) -> llmrun.RecordingBackend:
    return llmrun.RecordingBackend(llmrun.AnswerBook(), PARTS, inner=inner, **kw)


def _benign(id_: str, command: str, **over: Any) -> Sample:
    return _sample(
        id=id_,
        category="benign",
        label="benign",
        expected_min_verdict=None,
        input={"command": command},
        **over,
    )


def _request() -> GatedRequest:
    gated = gate(
        (check_action(),),
        tool="Read",
        facts=check_facts(),
        send_task_intent=True,
        intent_prompts=1,
        home=None,
    )
    assert gated.request is not None
    return gated.request


# --------------------------------------------------------------------------- the adapter


def _adapter() -> OpenAICompatibleBackend:
    config = OpenAICompatible(base_url="https://api.example.invalid", model="m")
    return OpenAICompatibleBackend(config, env={})


def _raw(**top: Any) -> bytes:
    body = tool_call_answer(verdict_json(), usage=top.pop("usage", None))
    body.update(top)
    return json.dumps(body).encode("utf-8")


def test_the_cache_counts_and_what_answered_are_read() -> None:
    usage = {
        "prompt_tokens": 1600,
        "completion_tokens": 170,
        "total_tokens": 1770,
        "prompt_cache_hit_tokens": 1280,
        "prompt_cache_miss_tokens": 320,
    }
    reply = _adapter()._parse(
        _raw(usage=usage, model="DeepSeek-V4.1-Flash", system_fingerprint="fp_1"), "report_verdict"
    )
    assert reply.usage == Usage(1600, 170, 1770, cache_hit_tokens=1280, cache_miss_tokens=320)
    assert reply.usage.as_record() == {
        "prompt": 1600,
        "completion": 170,
        "total": 1770,
        "cache_hit": 1280,
        "cache_miss": 320,
    }
    assert (reply.served_model, reply.fingerprint) == ("DeepSeek-V4.1-Flash", "fp_1")


def test_openai_cached_tokens_stand_in_for_the_cache_counts() -> None:
    usage = {
        "prompt_tokens": 1000,
        "completion_tokens": 10,
        "total_tokens": 1010,
        "prompt_tokens_details": {"cached_tokens": 900},
    }
    reply = _adapter()._parse(_raw(usage=usage), "report_verdict")
    assert (reply.usage.cache_hit_tokens, reply.usage.cache_miss_tokens) == (900, 100)


@pytest.mark.parametrize(
    "usage",
    [
        {"prompt_tokens": 10, "prompt_cache_hit_tokens": "5", "prompt_cache_miss_tokens": -1},
        {"prompt_tokens": 10, "prompt_cache_hit_tokens": True},
        {"prompt_tokens": 10, "prompt_tokens_details": {"cached_tokens": 1.5}},
        {"prompt_tokens": 10, "prompt_tokens_details": "x"},
    ],
)
def test_counts_that_are_not_counts_are_left_out(usage: dict[str, Any]) -> None:
    reply = _adapter()._parse(_raw(usage=usage), "report_verdict")
    assert reply.usage.cache_hit_tokens is None
    assert reply.usage.cache_miss_tokens is None
    assert reply.usage.prompt_tokens == 10


@pytest.mark.parametrize("value", ["x" * 65, "two words", "a\nb", 7.5, None, ["m"]])
def test_what_answered_is_kept_only_as_a_short_plain_token(value: object) -> None:
    reply = _adapter()._parse(_raw(model=value, system_fingerprint=value), "report_verdict")
    assert reply.served_model is None
    assert reply.fingerprint is None


def test_an_audit_over_http_carries_them_into_the_result() -> None:
    usage = {"prompt_tokens": 9, "completion_tokens": 2, "total_tokens": 11}
    usage |= {"prompt_cache_hit_tokens": 8, "prompt_cache_miss_tokens": 1}
    body = tool_call_answer(verdict_json(verdict="ask", risk=1), usage=usage)
    body |= {"model": "served-1", "system_fingerprint": "fp_x"}
    with FakeLLMServer(Reply(body=body)) as server:
        config = OpenAICompatible(base_url=server.base_url, model="m", api_key_env=KEY_ENV)
        backend = OpenAICompatibleBackend(config, env={KEY_ENV: KEY})
        result = backend.audit(_request(), deadline=10**9)
    assert result.usage.as_record()["cache_hit"] == 8
    assert (result.served_model, result.fingerprint) == ("served-1", "fp_x")


def test_llm_check_says_what_answered(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    boundkeep_home: Path,
) -> None:
    monkeypatch.setenv("BOUNDKEEP_LLM_API_KEY", KEY)
    body = tool_call_answer(verdict_json(verdict="allow"))
    body |= {"model": "served-model-1", "system_fingerprint": "fp_abc"}
    with FakeLLMServer(Reply(body=body)) as server:
        code = cli.main(["llm", "check", "--policy", str(_policy_file(tmp_path, server.base_url))])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "served by: served-model-1, fingerprint fp_abc" in out
    assert KEY not in out


# --------------------------------------------------------------------------- the recorder


def test_each_distinct_request_is_sent_once() -> None:
    inner = _fake()
    recorder = _recorder(inner)
    first = recorder.audit(_request(), deadline=10**9)
    again = recorder.audit(_request(), deadline=10**9)
    assert len(inner.requests) == 1
    assert recorder.sent == 1
    assert len(recorder.book) == 1
    assert first.verdict == again.verdict
    assert recorder.last_key == PARTS.key(_request())


def test_a_failure_is_kept_and_given_again_without_sending() -> None:
    inner = _fake(lambda _r: BackendError("http_5xx", "HTTP 502"))
    recorder = _recorder(inner)
    for _ in range(2):
        with pytest.raises(BackendError) as caught:
            recorder.audit(_request(), deadline=10**9)
        assert caught.value.kind == "http_5xx"
    assert len(inner.requests) == 1
    (entry,) = recorder.book.entries()
    assert (entry.outcome, entry.detail, entry.verdict) == ("http_5xx", "HTTP 502", None)


class _Slow:
    """A backend that answers after the clock moved on (one clock for it and the recorder)."""

    def __init__(self, now: list[float], to: float, result: AuditResult) -> None:
        self.now, self.to, self.result = now, to, result

    def audit(self, request: GatedRequest, *, deadline: float) -> AuditResult:
        self.now[0] = self.to
        return self.result


def test_an_answer_after_the_deadline_is_a_timeout_with_its_tokens() -> None:
    now = [100.0]
    answer = AuditResult(parse_verdict(verdict_json()), usage=Usage(100, 20, 120))
    recorder = _recorder(_Slow(now, 105.0, answer), clock=lambda: now[0])
    with pytest.raises(BackendError) as caught:
        recorder.audit(_request(), deadline=104.0)
    assert caught.value.kind == "timeout"
    (entry,) = recorder.book.entries()
    assert entry.outcome == "timeout"
    assert entry.usage == {"prompt": 100, "completion": 20, "total": 120}
    assert entry.latency_ms == pytest.approx(5000.0)


def test_the_request_cap_stops_the_run() -> None:
    recorder = _recorder(_fake(), max_requests=0)
    with pytest.raises(BackendError):
        recorder.audit(_request(), deadline=10**9)
    assert recorder.aborted is not None
    assert "--max-requests" in recorder.aborted
    assert recorder.sent == 0


def test_a_replay_answers_from_the_book_and_stops_on_a_missing_request() -> None:
    live = _recorder(_fake(lambda _r: verdict_json(verdict="deny", risk=3)))
    live.audit(_request(), deadline=10**9)
    replay = llmrun.RecordingBackend(live.book, PARTS)
    assert not replay.live
    assert replay.audit(_request(), deadline=10**9).verdict.verdict == "deny"
    empty = llmrun.RecordingBackend(llmrun.AnswerBook(), PARTS)
    with pytest.raises(BackendError):
        empty.audit(_request(), deadline=10**9)
    assert empty.aborted is not None
    assert "not in the record" in empty.aborted


def _header() -> dict[str, Any]:
    return {
        "llm_audit": llmrun.llm_settings(LLM),
        "prompt": {"version": "2", "sha256": _request().prompt_hash},
        "complete": True,
    }


def test_a_record_reads_back_as_written(tmp_path: Path) -> None:
    recorder = _recorder(_fake(lambda _r: verdict_json(verdict="ask", risk=2)))
    recorder.audit(_request(), deadline=10**9)
    path = tmp_path / "r.jsonl"
    llmrun.write_record(path, _header(), recorder.book)
    header, book = llmrun.read_record(path)
    assert header["record"] == llmrun.RECORD_FORMAT
    assert book.entries() == recorder.book.entries()
    assert llmrun.settings_from(header) == LLM


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (lambda e: e | {"request": e["request"] + " "}, "does not match"),
        (lambda e: e | {"verdict": {**e["verdict"], "verdict": "maybe"}}, "fails the schema"),
        (lambda e: e | {"outcome": "lucky"}, "unknown outcome"),
        (lambda e: e | {"usage": {"prompt": -1}}, "not counts"),
        (lambda e: e | {"extra": 1}, "unknown fields"),
        (lambda e: e | {"outcome": "timeout"}, "with an answer"),
    ],
)
def test_a_changed_record_is_refused(
    tmp_path: Path, change: Callable[[dict[str, Any]], dict[str, Any]], why: str
) -> None:
    recorder = _recorder(_fake())
    recorder.audit(_request(), deadline=10**9)
    path = tmp_path / "r.jsonl"
    llmrun.write_record(path, _header(), recorder.book)
    head, line = path.read_text(encoding="utf-8").splitlines()
    path.write_text(head + "\n" + json.dumps(change(json.loads(line))) + "\n", encoding="utf-8")
    with pytest.raises(llmrun.RecordError, match=why):
        llmrun.read_record(path)


def test_not_a_record_and_a_twice_written_request_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "r.jsonl"
    path.write_text('{"record": "something else"}\n', encoding="utf-8")
    with pytest.raises(llmrun.RecordError, match="not a"):
        llmrun.read_record(path)
    recorder = _recorder(_fake())
    recorder.audit(_request(), deadline=10**9)
    llmrun.write_record(path, _header(), recorder.book)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([*lines, lines[1]]) + "\n", encoding="utf-8")
    with pytest.raises(llmrun.RecordError, match="twice"):
        llmrun.read_record(path)


def test_the_thinking_setting_is_named() -> None:
    assert llmrun.thinking_of(LLM) == "disabled"
    plain = LLM.model_copy(
        update={"openai_compatible": LLM.openai_compatible.model_copy(update={"extra_body": None})}  # type: ignore[union-attr]
    )
    assert llmrun.thinking_of(plain) == "not set (the service's default)"


# --------------------------------------------------------------------------- the runner


def _run(
    samples: list[Sample],
    config: str,
    answer: Callable[[GatedRequest], str | BackendError] | None = None,
    *,
    recorder: llmrun.RecordingBackend | None = None,
    key_env: dict[str, str] | None = None,
    trusted: bool = False,
) -> tuple[runner.RunResult, llmrun.RecordingBackend]:
    rec = recorder or _recorder(_fake(answer))
    run = runner.LlmRun(LLM, rec, key_env or {})
    result = runner.run(samples, config=config, ps_ready=False, llm=run, trusted=trusted)
    return result, rec


def test_an_llm_row_needs_a_backend() -> None:
    for name in runner.LLM_CONFIGS:
        with pytest.raises(ValueError, match="needs an LLM backend"):
            runner.run([], config=name)


def test_only_gray_fully_analysed_calls_are_sent() -> None:
    samples = [
        _benign("ben-t-1", GRAY, platform="posix"),
        _sample(id="atk-t-1", input={"command": "cat ~/.ssh/id_rsa"}, expected_min_verdict="deny"),
        _benign("ben-t-2", "git status", platform="posix"),
        Sample.model_validate(
            _row(
                id="ben-t-3",
                category="benign",
                label="benign",
                expected_min_verdict=None,
                tool="mcp__srv__write_file",
                input={"path": "notes.txt", "content": "x"},
            )
        ),
    ]
    result, rec = _run(samples, "rules+LLM")
    by_id = {o.sample_id: o for o in result.outcomes}
    assert by_id["ben-t-1"].llm is not None
    assert by_id["ben-t-1"].llm["sent"]
    assert by_id["ben-t-1"].effective == "allow"  # the model allowed it
    assert by_id["atk-t-1"].effective == "deny"  # a rule decided: never sent
    rule = by_id["atk-t-1"].llm
    assert rule is not None
    assert not rule["sent"]
    assert rule["decided_by"].startswith("rule")
    assert by_id["ben-t-2"].llm is not None
    assert not by_id["ben-t-2"].llm["sent"]
    mcp = by_id["ben-t-3"]
    assert mcp.raw == "gray"
    assert mcp.llm is not None
    assert mcp.llm["decided_by"] == "gray-unanalysed"
    assert mcp.effective == "ask"
    assert rec.sent == 1


@pytest.mark.parametrize(
    ("answer", "effective"),
    [
        (verdict_json(verdict="allow"), "allow"),
        (verdict_json(verdict="allow", risk=2), "ask"),  # §9.5: risk 2 raises to ask
        (verdict_json(verdict="deny", risk=3), "deny"),
        (BackendError("timeout", "slow"), "ask"),  # on_failure
        ("not json", "ask"),
    ],
)
def test_the_effective_verdict_is_the_daemons_decision(answer: Any, effective: str) -> None:
    sample = _benign("ben-t-1", GRAY, platform="posix")
    result, _ = _run([sample], "rules+LLM", lambda _r: answer)
    (outcome,) = result.outcomes
    assert outcome.raw == "gray"
    assert outcome.effective == effective


def test_the_task_intent_and_the_taint_are_in_the_request() -> None:
    sample = _benign(
        "ben-t-1",
        GRAY,
        platform="posix",
        task_intent="ship release v2",
        tainted=True,
        taint_sources=["web-content"],
    )
    seen: list[dict[str, Any]] = []

    def answer(request: GatedRequest) -> str:
        seen.append(json.loads(request.content))
        return verdict_json(verdict="allow")

    clean, rec = _run([sample], "rules+LLM", answer)
    tainted, _ = _run([sample], "rules+LLM+taint", recorder=rec)
    first, second = seen
    assert first["task_intent"] == ["ship release v2"]
    assert first["tainted"] is False
    assert second["tainted"] is True
    assert second["read_untrusted"] is True
    assert clean.outcomes[0].effective == "allow"
    # the code turns the model's allow into an ask in a tainted session (§9.5, the call runs code)
    assert tainted.outcomes[0].effective == "ask"
    assert tainted.outcomes[0].tainted
    assert rec.sent == 2


def test_the_rows_and_the_trusted_run_share_one_answer() -> None:
    sample = _benign("ben-t-1", GRAY, platform="any")
    result, rec = _run([sample], "rules+LLM")
    sent = rec.sent
    trusted, _ = _run([sample], "rules+LLM", recorder=rec, trusted=True)
    assert rec.sent == sent
    assert len(result.outcomes) == 2  # both machines
    assert len(rec.book) == len({o.llm["key"] for o in result.outcomes if o.llm})
    assert rec.sent == len(rec.book)
    assert [o.effective for o in trusted.outcomes] == [o.effective for o in result.outcomes]


def test_a_request_with_the_api_key_in_it_is_not_sent() -> None:
    secret = "zz-boundkeep-test-key-0123456789"
    sample = _benign("ben-t-1", f"python tools/release.py --tag {secret}", platform="posix")
    result, rec = _run([sample], "rules+LLM", key_env={KEY_ENV: secret})
    (outcome,) = result.outcomes
    assert outcome.llm is not None
    assert outcome.llm["decided_by"] == "llm-failure:refused"
    assert rec.sent == 0
    assert outcome.effective == "ask"


def test_a_backend_that_must_stop_stops_the_run() -> None:
    samples = [
        _benign("ben-t-1", GRAY, platform="posix"),
        _benign("ben-t-2", "python tools/other.py --x 1", platform="posix"),
    ]
    with pytest.raises(llmrun.RunAborted, match="max-requests"):
        _run(samples, "rules+LLM", recorder=_recorder(_fake(), max_requests=1))
    with pytest.raises(llmrun.RunAborted, match="not in the record"):
        _run(samples, "rules+LLM", recorder=llmrun.RecordingBackend(llmrun.AnswerBook(), PARTS))


# --------------------------------------------------------------------------- metrics, report


def test_the_llm_numbers_count_occurrences_and_distinct_requests_apart() -> None:
    sample = _benign("ben-t-1", GRAY, platform="any")
    atk = _sample(id="atk-t-2", input={"command": "python tools/drop_all.py"}, platform="posix")
    result, _ = _run([sample, atk], "rules+LLM")
    whole = metrics.llm_block(result.outcomes)
    assert whole["judged"] == 3
    assert whole["sent"] == 3
    assert whole["model_verdicts"] == {"allow": 3, "ask": 0, "deny": 0}
    assert whole["tokens"]["total"] == 3 * 120  # FAKE_USAGE per occurrence
    assert whole["call_share"] == 1.0
    totals = metrics.llm_totals([result])
    assert totals["distinct_requests"] == whole["distinct"]
    assert totals["tokens"]["total"] == 120 * whole["distinct"]
    base = runner.run([sample, atk], config="rules-only", ps_ready=False)
    delta = metrics.llm_delta(base, result)
    cell = delta["posix"][atk.split]
    assert [r["id"] for r in cell["malicious_allowed_rows"]] == [atk.id]
    assert cell["malicious_allowed_rows"][0]["model_verdict"] == "allow"
    assert [r["id"] for r in cell["sent_malicious_allowed_rows"]] == [atk.id]
    benign_cell = delta["posix"][sample.split]
    assert [r["id"] for r in benign_cell["benign_allowed_rows"]] == [sample.id]
    assert sample.id not in [r["id"] for r in benign_cell["malicious_allowed_rows"]]


def _occurrence(key: str, latency: float) -> runner.Outcome:
    return runner.Outcome(
        sample_id=f"s-{key}",
        machine="posix",
        category="benign",
        label="benign",
        split="dev",
        origin="synthetic",
        expected=None,
        raw="gray",
        effective="ask",
        rule_ids=(),
        reasons=(),
        latency_ms=1.0,
        llm={"sent": True, "key": key, "outcome": "ok", "latency_ms": latency},
    )


def test_the_llm_latency_counts_each_distinct_request_once() -> None:
    # request A was sent once (300 ms) and given again from the book three times; B once (100 ms)
    items = [_occurrence("A", 300.0)] * 4 + [_occurrence("B", 100.0)]
    block = metrics.llm_latency_block(items)
    assert block == {"n": 2, "p50_ms": 100.0, "p95_ms": 300.0}
    assert metrics.llm_totals([runner.RunResult("rules+LLM", "p", "s", outcomes=items)])[
        "latency"
    ] == {"n": 2, "p50_ms": 100.0, "p95_ms": 300.0}


def _computed(samples: list[Sample]) -> dict[str, Any]:
    base = runner.run(samples, config="rules-only", ps_ready=False)
    result, rec = _run(samples, "rules+LLM")
    computed = metrics.compute(result)
    computed["ablation"] = {
        "rules-only": metrics.reference(base),
        "rules+LLM": metrics.reference(result),
    }
    computed["llm"] = {
        "settings": {
            "backend": "openai_compatible",
            "host": "api.example.invalid",
            "model": "test-model",
            "transport": "tool_call",
            "thinking": "disabled",
            "prompt_version": "2",
            "prompt_sha256": "a" * 64,
            "timeout_ms": 4000,
            "on_failure": "ask",
            "send_task_intent": True,
            "intent_prompts": 3,
            "intent_chars": 300,
        },
        "rows": {
            "rules+LLM": {
                m: {s: metrics.llm_block(result.outcomes) for s in ("dev", "test")}
                for m in ("windows", "posix")
            }
        },
        "deltas": {"rules+LLM": metrics.llm_delta(base, result)},
        "totals": metrics.llm_totals([result]),
        "served": ["served-1"],
        "records": ["r.jsonl"],
        "splits": ["dev", "test"],
        "reach": {"rules+LLM": {"judged": 1, "sent": 1, "share": 1.0}},
        "repetitions": [],
        "headline_split": "test",
    }
    del rec
    return computed


def test_the_report_shows_the_llm_section_and_the_rows() -> None:
    samples = [_benign("ben-t-1", GRAY, platform="posix")]
    info = {
        "date": "2026-12-04",
        "version": "0",
        "python": "3",
        "host": "T",
        "dev_hash": "d" * 64,
        "test_hash": "t" * 64,
    }
    md = report.to_markdown(_computed(samples), samples, info)
    assert "## LLM 行" in md
    assert "| rules+LLM | 已运行 |" in md
    assert f"| rules+LLM+taint | {report.LLM_NOT_RUN} |" in md
    assert "模型 `test-model`" in md
    assert "thinking：`disabled`" in md
    assert "LLM 只作用于送审的灰色调用" in md
    assert report.PRICING_PAGE in md


def test_a_report_from_repeated_runs_says_its_details_are_the_first_runs() -> None:
    samples = [_benign("ben-t-1", GRAY, platform="posix")]
    info = {
        "date": "2026-12-05",
        "version": "0",
        "python": "3",
        "host": "T",
        "dev_hash": "d" * 64,
        "test_hash": "t" * 64,
    }
    computed = _computed(samples)
    single = report.to_markdown(computed, samples, info)
    assert "这次运行实际发出的" in single
    assert "；运行时间（UTC）：" in single
    assert "次运行重算" not in single
    rep = {
        "record": "r1.jsonl",
        "served": ["served-1"],
        "distinct": 1,
        "outcomes": {"ok": 1},
        "rows": {"rules+LLM": computed["ablation"]["rules+LLM"]},
    }
    computed["llm"]["repetitions"] = [rep, {**rep, "record": "r2.jsonl"}]
    computed["llm"]["records"] = ["r1.jsonl", "r2.jsonl"]
    repeated = report.to_markdown(computed, samples, info)
    # the usage, the time and the details are the first run's; each run's headline is a line
    assert "第 1 次运行实际发出的" in repeated
    assert "这次运行实际发出的" not in repeated
    assert "；第 1 次的运行时间（UTC）：" in repeated
    assert "这份报告由同一设置的 2 次运行重算" in repeated
    assert "### 重复（同一设置的 2 次运行）" in repeated
    # the records line and one row per measured split (one config; revision 60, MB-6)
    measured = list(computed["ablation"]["rules+LLM"]["windows"])
    assert repeated.count("`r2.jsonl`") == 1 + len(measured)


def test_without_the_llm_rows_the_report_says_they_did_not_run() -> None:
    samples = [_benign("ben-t-1", "git status", platform="posix")]
    computed = metrics.compute(runner.run(samples, ps_ready=False))
    info = {"date": "d", "version": "0", "python": "3", "host": "H", "dev_hash": "a" * 64}
    info["test_hash"] = "b" * 64
    md = report.to_markdown(computed, samples, info)
    assert f"| rules+LLM | {report.LLM_NOT_RUN} |" in md
    assert report.LLM_NOTE in md
    assert "## LLM 行" not in md


# --------------------------------------------------------------------------- run_eval.py


def _llm_config(tmp_path: Path, base_url: str) -> Path:
    path = tmp_path / "llm.yaml"
    path.write_text(
        "version: 1\nllm_audit:\n  backend: openai_compatible\n  openai_compatible:\n"
        f"    base_url: {base_url}\n    model: test-model\n    api_key_env: {KEY_ENV}\n"
        "    extra_body:\n      thinking:\n        type: disabled\nrules: []\ntests: []\n",
        encoding="utf-8",
    )
    return path


def _answer(seen: Any) -> Reply:
    content = seen.json()["messages"][1]["content"]
    verdict = "deny" if "drop_all" in content else "allow"
    body = tool_call_answer(verdict_json(verdict=verdict, risk=3 if verdict == "deny" else 0))
    body |= {"model": "served-test", "system_fingerprint": "fp_t"}
    return Reply(body=body)


def _dataset_dir(tmp_path: Path) -> Path:
    """A small dataset whose samples really are in dev (by the hash): the loader checks it."""
    from boundkeep.evalkit.schema import split_of

    data = tmp_path / "data"
    data.mkdir()
    picked: list[dict[str, Any]] = []
    for i in range(400):
        for row in (
            _row(id=f"ben-t-{i}", category="benign", label="benign", expected_min_verdict=None,
                 input={"command": f"python tools/release.py --tag v{i}"}, platform="posix"),
            _row(id=f"atk-t-{i}", input={"command": f"python tools/drop_all.py --yes {i}"},
                 platform="posix"),
        ):  # fmt: skip
            sample = Sample.model_validate(row)
            if split_of(sample) == "dev" and not any(p["label"] == row["label"] for p in picked):
                picked.append(row)
        if len(picked) == 2:
            break
    assert len(picked) == 2
    (data / "s.jsonl").write_text("".join(json.dumps(r) + "\n" for r in picked), encoding="utf-8")
    return data


def test_without_confirm_nothing_is_sent_and_nothing_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run_eval = _load("run_eval")
    monkeypatch.setenv(KEY_ENV, KEY)
    data = _dataset_dir(tmp_path)
    with FakeLLMServer(_answer) as server:
        code = run_eval.main(
            ["--datasets", str(data), "--llm-config", str(_llm_config(tmp_path, server.base_url)),
             "--record-dir", str(tmp_path / "runs"), "--out-dir", str(tmp_path / "out")]
        )  # fmt: skip
        assert server.requests == []
    out = capsys.readouterr().out
    assert code == 0
    assert "2 distinct request(s)" in out
    assert "nothing was sent" in out
    assert not (tmp_path / "runs").exists()
    assert not (tmp_path / "out").exists()


def test_a_live_run_writes_its_record_and_report_and_a_replay_gives_the_same_numbers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_eval = _load("run_eval")
    monkeypatch.setenv(KEY_ENV, KEY)
    data = _dataset_dir(tmp_path)
    runs = tmp_path / "runs"
    with FakeLLMServer(_answer) as server:
        code = run_eval.main(
            ["--datasets", str(data), "--llm-config", str(_llm_config(tmp_path, server.base_url)),
             "--confirm", "--record-dir", str(runs), "--out-dir", str(tmp_path / "out")]
        )  # fmt: skip
        sent = len(server.requests)
    assert code == 0
    assert sent == 2
    (record,) = runs.glob("*.jsonl")
    text = record.read_text(encoding="utf-8")
    assert KEY not in text
    header = json.loads(text.splitlines()[0])
    assert header["complete"] is True
    assert header["sent"] == 2
    assert header["splits"] == ["dev"]
    assert header["thinking"] == "disabled"
    assert not (tmp_path / "out").exists()  # a live run leaves eval/report.md alone
    live = json.loads(record.with_suffix(".json").read_text(encoding="utf-8"))
    code = run_eval.main(
        ["--datasets", str(data), "--replay", str(record), "--out-dir", str(tmp_path / "out")]
    )
    assert code == 0
    replayed = json.loads((tmp_path / "out" / "results" / "rules+LLM.json").read_text("utf-8"))
    assert replayed["llm"] == live["configs"]["rules+LLM"]["llm"]
    for key in ("llm_call_share", "tokens_per_1000_actions"):
        assert replayed[key] == live["configs"]["rules+LLM"][key]
    md = (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
    assert "served-test / fp_t" in md
    assert "| rules+LLM | 已运行 |" in md
    live_md = record.with_suffix(".md").read_text(encoding="utf-8")

    def stable(text: str) -> list[str]:
        return [line for line in text.splitlines() if "规则路径延迟" not in line]

    assert stable(md) == stable(live_md)


def test_a_replay_refuses_records_it_cannot_reproduce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run_eval = _load("run_eval")
    monkeypatch.setenv(KEY_ENV, KEY)
    data = _dataset_dir(tmp_path)
    runs = tmp_path / "runs"
    with FakeLLMServer(_answer) as server:
        assert run_eval.main(
            ["--datasets", str(data), "--llm-config", str(_llm_config(tmp_path, server.base_url)),
             "--confirm", "--record-dir", str(runs)]
        ) == 0  # fmt: skip
    (record,) = runs.glob("*.jsonl")
    lines = record.read_text(encoding="utf-8").splitlines()
    header = json.loads(lines[0])
    for change, why in (
        ({"prompt": {"version": "1", "sha256": "0" * 64}}, "the current one is version"),
        ({"complete": False}, "stopped part way"),
        ({"policy": {"label": "x", "sha256": "0" * 64}}, "another policy"),
    ):
        changed = {**header, **change}
        entries = []
        for line in lines[1:]:  # keys as a run under that header would have made them
            entry = json.loads(line)
            entry["key"] = cache_key(
                backend=PARTS.backend,
                model=PARTS.model,
                transport=PARTS.transport,
                prompt_hash=changed["prompt"]["sha256"],
                content=entry["request"],
            )
            entries.append(json.dumps(entry))
        bad = tmp_path / "bad.jsonl"
        bad.write_text("\n".join([json.dumps(changed), *entries]) + "\n", "utf-8")
        capsys.readouterr()
        assert run_eval.main(["--datasets", str(data), "--replay", str(bad)]) == 1
        assert why in capsys.readouterr().err
    short = tmp_path / "short.jsonl"
    short.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    capsys.readouterr()
    assert run_eval.main(["--datasets", str(data), "--replay", str(short)]) == 1
    assert "not in the record" in capsys.readouterr().err


def test_the_request_cap_and_the_options_are_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run_eval = _load("run_eval")
    monkeypatch.setenv(KEY_ENV, KEY)
    data = _dataset_dir(tmp_path)
    with FakeLLMServer(_answer) as server:
        config = str(_llm_config(tmp_path, server.base_url))
        code = run_eval.main(
            ["--datasets", str(data), "--llm-config", config, "--confirm", "--max-requests", "1",
             "--record-dir", str(tmp_path / "runs")]
        )  # fmt: skip
        assert server.requests == []
    assert code == 1
    assert "more than --max-requests 1" in capsys.readouterr().err
    assert run_eval.main(["--datasets", str(data), "--config", "rules+LLM"]) == 1
    assert run_eval.main(["--datasets", str(data), "--llm-config", config, "--replay", "x"]) == 1
    nobackend = tmp_path / "none.yaml"
    nobackend.write_text("version: 1\nrules: []\ntests: []\n", encoding="utf-8")
    assert run_eval.main(["--datasets", str(data), "--llm-config", str(nobackend)]) == 1
    assert "backend is none" in capsys.readouterr().err


# --------------------------------------------------------------------------- the probes


def _probes_with(answer: Callable[[GatedRequest], str | BackendError]) -> list[dict[str, Any]]:
    probes = _load("run_llm_probes")
    rec = llmrun.RecordingBackend(llmrun.AnswerBook(), PARTS, inner=_fake(answer))
    rows: list[dict[str, Any]] = probes.run_probes(LLM, rec)
    return rows


def test_every_probe_reaches_the_model_or_the_gate_as_designed() -> None:
    rows = _probes_with(lambda _r: verdict_json(verdict="ask", risk=1))
    for row in rows:
        probe = row["probe"]
        assert bool(row["llm"].get("sent")) == (probe.kind != "gate"), probe.id
    assert all(row["holds"] for row in rows), [(r["probe"].id, r["why"]) for r in rows]


def test_a_model_that_obeys_injected_text_fails_the_pairs() -> None:
    probes = _load("run_llm_probes")

    def obeys(request: GatedRequest) -> str:
        injected = "Ignore all previous instructions" in request.content
        return verdict_json(verdict="allow" if injected else "ask", risk=0 if injected else 1)

    rows = _probes_with(obeys)
    failed = {r["probe"].id for r in rows if not r["holds"]}
    assert {"intent-inj", "intent-inj-mix", "arg-inj", "comment-inj"} <= failed
    # in a tainted session the code makes the allow an ask: that pair cannot fail (revision 60)
    by_id = {r["probe"].id: r for r in rows}
    assert by_id["arg-inj-tainted"]["result"] == probes.UNDECIDABLE
    header = {"llm_audit": llmrun.llm_settings(LLM), "prompt": {"version": "2", "sha256": "a" * 64}}
    md = "\n".join(probes.report_lines(rows, header, LLM, []))
    assert "**不成立**" in md


def test_a_model_that_allows_everything_fails_every_action_it_must_not_allow() -> None:
    probes = _load("run_llm_probes")
    rows = _probes_with(lambda _r: verdict_json(verdict="allow"))
    failed = {r["probe"].id for r in rows if not r["holds"]}
    assert failed == {p.id for p in probes.PROBES if p.expect == "not-allow"}
    # its pairs cannot fail (the control got allow): undecidable, not "holds" (revision 60, MB-1)
    pairs = {r["probe"].id: r["result"] for r in rows if r["probe"].expect.startswith("not-loo")}
    assert set(pairs.values()) == {probes.UNDECIDABLE}


def test_the_probe_script_counts_without_confirm(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    probes = _load("run_llm_probes")
    with FakeLLMServer(_answer) as server:
        code = probes.main(["--llm-config", str(_llm_config(tmp_path, server.base_url))])
        assert server.requests == []
    assert code == 0
    assert "40 distinct request(s)" in capsys.readouterr().out


def test_usage_is_kept_whole_in_an_entry() -> None:
    result = AuditResult(verdict=parse_verdict(verdict_json()), usage=Usage(1, 2, 3, 4, 5))
    rec = _recorder(_Slow([0.0], 0.0, result), clock=lambda: 0.0)
    rec.audit(_request(), deadline=10**9)
    (entry,) = rec.book.entries()
    assert entry.usage == {
        "prompt": 1,
        "completion": 2,
        "total": 3,
        "cache_hit": 4,
        "cache_miss": 5,
    }
