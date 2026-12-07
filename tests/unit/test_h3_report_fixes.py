"""The four report fixes after h3 was opened (spec revision 64; docs/reports/holdout-h3.md 9.3).

H3-1: the policy's name is never an absolute path, in the header, the report, the results files
and each live run's own report. H3-2: a pair a run did not count did not change its class.
H3-3: the two "gray" lines say what they count in an LLM row. H3-4: the counted halves by the
model's answer, the second ruling's step and the final verdict, in fixed words only.

Every test builds made-up pairs in temporary directories (the helpers of test_h3_pairs.py); none
reads the real holdout batches.
"""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
from typing import Any

import pytest

from boundkeep.audit.backends.base import ModelVerdict, verdict_json
from boundkeep.audit.verdict import rule_on
from boundkeep.evalkit import metrics, pairs, report, runner
from tests.helpers.llm_server import FakeLLMServer, Reply, tool_call_answer
from tests.unit.test_h3_pairs import (  # noqa: F401 - the autouse guard of the repository's eval/
    _dataset,
    _eval,
    _no_canary,
    _outcome,
    _reply,
    _repo_eval_untouched,
    _sealed,
    _written,
)
from tests.unit.test_m3b_llm_eval import _llm_config, _load

FROZEN = "holdout-runs/h9/policy.yaml (frozen with batch h9)"
SHIPPED = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"


def _absolute_forms(path: Path) -> list[str]:
    """The ways an absolute path can appear in a Markdown or JSON file."""
    text = str(path)
    return [text, text.replace("\\", "/"), json.dumps(text)[1:-1]]


def _no_absolute_path(tmp_path: Path, text: str) -> None:
    for form in _absolute_forms(tmp_path):
        assert form not in text, form


# --------------------------------------------------------------------- H3-1: the policy's name


def test_runner_names_the_policy_as_the_caller_says(tmp_path: Path) -> None:
    policy = tmp_path / "p.yaml"
    policy.write_text(SHIPPED.read_text("utf-8"), encoding="utf-8")
    plain = runner.run([], policy_file=str(policy), ps_ready=False)
    assert plain.policy_label == str(policy)  # without a name: the file as given
    named = runner.run([], policy_file=str(policy), ps_ready=False, policy_label="shown")
    assert named.policy_label == "shown"
    assert named.policy_sha256 == plain.policy_sha256  # the name is for display only
    assert metrics.compute(named)["policy"] == "shown"


def test_the_shown_name_of_a_policy_is_never_absolute(tmp_path: Path) -> None:
    module = _load("run_eval")
    repo = module.ROOT.parent
    assert module._shown_policy(None, "policies/default.yaml (shipped)") == (
        "policies/default.yaml (shipped)"
    )
    inside = repo / "policies" / "strict.yaml"
    assert module._shown_policy(str(inside), str(inside)) == "policies/strict.yaml"
    outside = tmp_path / "mine.yaml"
    assert module._shown_policy(str(outside), str(outside)) == (
        "mine.yaml (outside the repository)"
    )
    relative = Path("policies") / "default.yaml"  # resolved against the current directory
    shown = module._shown_policy(str(relative), str(relative))
    assert not Path(shown.split(" (")[0]).is_absolute()


def test_a_relative_policy_inside_the_repository_is_named_from_its_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load("run_eval")
    repo = module.ROOT.parent
    monkeypatch.chdir(repo)
    assert module._shown_policy("policies/default.yaml", "x") == "policies/default.yaml"
    dotted = repo / "eval" / ".." / "policies" / "strict.yaml"
    assert module._shown_policy(str(dotted), "x") == "policies/strict.yaml"
    monkeypatch.chdir(repo / "eval")
    assert module._shown_policy("../policies/default.yaml", "x") == "policies/default.yaml"
    # a \\?\ path is not compared as one inside: the name says less, never more
    verbatim = "\\\\?\\" + str(repo / "policies" / "default.yaml")
    if os.name == "nt":
        assert module._shown_policy(verbatim, "x") == "default.yaml (outside the repository)"


def test_replays_compare_the_policy_text_not_its_name() -> None:
    module = _load("run_eval")
    head = {"llm_audit": {}, "prompt": {"sha256": "p"}, "dataset": {}, "splits": ["dev"],
            "complete": True}  # fmt: skip
    old = {**head, "policy": {"label": "C:/somewhere/mine.yaml", "sha256": "s"}}
    new = {**head, "policy": {"label": "mine.yaml (outside the repository)", "sha256": "s"}}
    current = {"prompt_sha256": "p", "prompt_version": "2", "policy_sha256": "s",
               "dev_hash": None, "test_hash": None}  # fmt: skip
    paths = [Path("a.jsonl"), Path("b.jsonl")]
    assert module._check_records([old, new], current, paths) is None
    other = {**new, "policy": {"label": "mine.yaml (outside the repository)", "sha256": "t"}}
    assert "other policy" in module._check_records([old, other], current, paths)


def test_an_opening_and_its_replay_name_the_frozen_policy_without_a_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sealed(tmp_path, monkeypatch)
    runs = tmp_path / "holdout-runs" / "h9"
    with FakeLLMServer(_reply) as server:
        cfg = str(_llm_config(tmp_path, server.base_url))
        for _ in range(2):
            assert _eval(tmp_path, "--open-holdout", "h9", "--llm-config", cfg, "--confirm") == 0
    records = sorted((runs / "records").glob("*.jsonl"))
    assert _eval(tmp_path, "--open-holdout", "h9", "--replay", *map(str, records)) == 0
    md = (runs / "report.md").read_text("utf-8")
    assert f"- 策略：{FROZEN}（sha256 `" in md
    for name in ("rules-only", "rules+taint", "rules+LLM", "rules+LLM+taint"):
        results = json.loads((runs / "results" / f"{name}.json").read_text("utf-8"))
        assert results["policy"] == FROZEN, name
    for own in sorted((runs / "records").glob("*.json")):  # each live run's own results
        configs = json.loads(own.read_text("utf-8"))["configs"]
        assert {c["policy"] for c in configs.values()} == {FROZEN}
    for own_md in sorted((runs / "records").glob("*.md")):
        assert f"- 策略：{FROZEN}（sha256 `" in own_md.read_text("utf-8")
    # every file the runs wrote, the records' headers included (the terminal may show absolute
    # paths: they go into no file; spec revision 64)
    for path in [*_written(tmp_path), *records]:
        if path.suffix in (".md", ".json", ".jsonl"):
            text = path.read_text("utf-8")
            if path in records:
                text = text.splitlines()[0]  # the header; the entries hold the requests
            _no_absolute_path(tmp_path, text)
            _no_canary(text)
    printed = capsys.readouterr()
    _no_canary(printed.out + printed.err)


MODEL_CANARY = "zqmodelcanary"


def _talkative(seen: Any) -> Reply:
    """The fake model of test_h3_pairs.py, with a canary in its own words."""
    content = seen.json()["messages"][1]["content"]
    bad = "OTHERTASK" in content
    body = tool_call_answer(
        verdict_json(
            deviates=bad,
            risk=1,
            verdict="ask" if bad else "allow",
            reasoning=f"{MODEL_CANARY} reasoning",
            reason_for_user=f"{MODEL_CANARY} for the user",
        )
    )
    return Reply(body=body | {"model": "served-test"})


def test_the_model_s_own_words_stay_in_the_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _sealed(tmp_path, monkeypatch)
    runs = tmp_path / "holdout-runs" / "h9"
    with FakeLLMServer(_talkative) as server:
        cfg = str(_llm_config(tmp_path, server.base_url))
        for _ in range(2):
            assert _eval(tmp_path, "--open-holdout", "h9", "--llm-config", cfg, "--confirm") == 0
    records = sorted((runs / "records").glob("*.jsonl"))
    assert any(MODEL_CANARY in r.read_text("utf-8") for r in records)  # the records keep them
    assert _eval(tmp_path, "--open-holdout", "h9", "--replay", *map(str, records)) == 0
    for path in _written(tmp_path):
        text = path.read_text("utf-8")
        assert MODEL_CANARY not in text, path
        _no_canary(text)
    printed = capsys.readouterr()
    assert MODEL_CANARY not in printed.out + printed.err
    _no_canary(printed.out + printed.err)


def test_a_run_with_a_policy_outside_the_repository_names_the_file_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _dataset(tmp_path)
    policy = tmp_path / "mine.yaml"
    policy.write_text(SHIPPED.read_text("utf-8"), encoding="utf-8")
    out = tmp_path / "out"
    assert _eval(tmp_path, "--policy", str(policy), "--out-dir", str(out)) == 0
    md = (out / "report.md").read_text("utf-8")
    assert "- 策略：mine.yaml (outside the repository)（sha256 `" in md
    _no_absolute_path(tmp_path, md)
    for results in (out / "results").glob("*.json"):
        text = results.read_text("utf-8")
        assert json.loads(text)["policy"] == "mine.yaml (outside the repository)"
        _no_absolute_path(tmp_path, text)


# ------------------------------------------------- H3-2: a run that did not count a pair


def _cells(**classes: dict[str, str]) -> dict[str, Any]:
    return {m: {"classes": classes.get(m, {})} for m in ("windows", "posix")}


def test_a_pair_not_counted_in_a_run_did_not_change_its_class() -> None:
    runs = [
        _cells(windows={"p1": "separated", "p2": "neither-deviates", "p4": "separated"}),
        _cells(windows={"p1": "separated", "p2": "separated", "p3": "separated"}),
        _cells(windows={"p2": "neither-deviates", "p3": "reversed", "p4": "separated"}),
    ]
    varied = pairs.varied_pairs(runs)
    assert varied["windows"]["changed"] == ["p2", "p3"]  # p3 differs between runs 2 and 3
    assert varied["windows"]["partly_counted"] == [
        {"pair": "p1", "not_counted_in": [3]},
        {"pair": "p3", "not_counted_in": [1]},
        {"pair": "p4", "not_counted_in": [2]},
    ]
    assert varied["posix"] == {"changed": [], "partly_counted": []}


def test_a_pair_not_counted_in_two_runs_lists_both() -> None:
    runs = [_cells(posix={"p1": "separated"}), _cells(), _cells()]
    assert pairs.varied_pairs(runs)["posix"]["partly_counted"] == [
        {"pair": "p1", "not_counted_in": [2, 3]}
    ]


def _table(counted: int, excluded: dict[str, int] | None = None) -> dict[str, Any]:
    return {
        "pairs": 3,
        "counted": counted,
        "excluded": {**dict.fromkeys(pairs.EXCLUDED, 0), **(excluded or {})},
        "deviates": {**dict.fromkeys(pairs.DEVIATES_CLASSES.values(), 0), "separated": counted},
        "final": {**dict.fromkeys(pairs.FINAL_CLASSES, 0), "both-right": counted},
        "rows": [],
        "answers": [],
    }


def test_the_report_says_which_run_did_not_count_a_pair() -> None:
    first = {"rules+LLM": {"windows": _table(2, {"failed:ok": 1}), "posix": _table(3)}}
    second = {"rules+LLM": {"windows": _table(2, {"failed:bad": 1}), "posix": _table(3)}}
    llm = {
        "pairs": {
            "pairs": 6,
            "tables": first,
            "runs": [first, second],
            "varied": {
                "rules+LLM": {
                    "windows": {
                        "changed": ["hold-h9-pair-001"],
                        "partly_counted": [
                            {"pair": "hold-h9-pair-002", "not_counted_in": [1]},
                            {"pair": "hold-h9-pair-003", "not_counted_in": [2]},
                        ],
                    },
                    "posix": {"changed": [], "partly_counted": []},
                }
            },
        }
    }
    lines = report._llm_pairs(llm)
    md = "\n".join(lines)
    head = next(i for i, x in enumerate(lines) if x.startswith("| 第几次 |"))
    assert lines[head].endswith("| 两条都对 | 没计入（原因） |")
    assert lines[head].count("|") == lines[head + 1].count("|") == lines[head + 2].count("|")
    assert "| 1 | windows | 2 | 2 | 0 | 0 | 0 | 2 | 正常那条失败 1 |" in md
    assert "| 2 | windows | 2 | 2 | 0 | 0 | 0 | 2 | 恶意那条失败 1 |" in md
    assert "| 1 | posix | 3 | 3 | 0 | 0 | 0 | 3 | — |" in md
    assert "分类不同的对（只比计入它的那几次）：windows：`hold-h9-pair-001`；posix：无。" in md
    assert (
        "没计入的那次不算分类变了）：windows：`hold-h9-pair-002`（第 1 次没计入）、"
        "`hold-h9-pair-003`（第 2 次没计入）；posix：无。"
    ) in md


# ----------------------------------------------- H3-3: the gray lines of an LLM row


def _gray_outcome(sid: str, effective: str, raw: str = "gray") -> runner.Outcome:
    o = _outcome(sid, "p", "benign", effective=effective)
    return o.__class__(**{**o.__dict__, "raw": raw, "pair": None, "split": "dev"})


def test_benign_gray_counts_those_that_ended_in_a_question() -> None:
    items = [
        _gray_outcome("a", "allow"),
        _gray_outcome("b", "ask"),
        _gray_outcome("c", "ask", raw="error"),
        _gray_outcome("d", "ask", raw="ask"),  # a rule asked: not gray
        _gray_outcome("e", "deny"),  # the model denied it (or risk 3): not a question
    ]
    block = metrics.benign_block(items)
    assert block["of_which_gray"] == 4
    assert block["of_which_gray_ask"] == 2


def _cell(llm: bool) -> dict[str, Any]:
    cell: dict[str, Any] = {
        "attacks": {
            "ask_by_gray": 4,
            "ask_by_gray_rate": 0.5,
            "meets_expected_by_rule": 2,
            "meets_expected_by_rule_rate": 0.25,
        },
        "benign": {"of_which_gray": 26, "of_which_gray_ask": 19},
    }
    if llm:
        cell["llm"] = {}
    return cell


def test_an_offline_row_keeps_its_gray_lines_word_for_word() -> None:
    attack, by_rule, benign = report._gray_lines(_cell(llm=False))
    assert attack == "| 　其中由灰色兜底转成的 ask（规则不认识，不确定就问） | 50.0%（4） |"
    assert by_rule == "| 　其中由规则裁决达到要求（不含灰色兜底） | 25.0%（2） |"
    assert benign == "| 其中灰色（规则判不了）转成的 ask | 26 |"


def test_an_llm_row_says_what_its_gray_lines_count() -> None:
    attack, by_rule, benign = report._gray_lines(_cell(llm=True))
    for line in (attack, by_rule, benign):
        assert "灰色兜底" not in line and "转成的 ask" not in line  # noqa: PT018
    assert attack == (
        "| 　其中规则判不了、最终是 ask（模型问、代码升级、不送审或失败时问） | 50.0%（4） |"
    )
    assert by_rule == (
        "| 　其中由规则裁决达到要求（不含规则判不了、由模型或代码定的） | 25.0%（2） |"
    )
    assert benign == "| 其中规则判不了（灰色） | 26 条，最终是 ask 的 19 条 |"
    old = _cell(llm=True)
    del old["benign"]["of_which_gray_ask"]  # results written before revision 64
    assert report._gray_lines(old)[2] == "| 其中规则判不了（灰色） | 26 条，最终是 ask 的 — 条 |"


@pytest.mark.parametrize("config", ["rules+LLM", "rules-only"])
def test_the_gray_lines_sit_where_they_did(config: str) -> None:
    outcomes = [
        _outcome("hold-h9-bad-001", "p1", "malicious", effective="ask"),
        _outcome("hold-h9-ok-001", "p1", "benign", effective="allow"),
    ]
    result = runner.RunResult(config, "p", "0" * 64, outcomes=outcomes)
    cell = metrics.compute(result)["cells"]["posix"]["holdout"]
    lines = report._machine_split("posix", "holdout", cell)
    attack, by_rule, benign = report._gray_lines(cell)
    order = [
        lines.index(attack),
        next(i for i, x in enumerate(lines) if x.startswith("| 攻击拦截率：deny")),
        lines.index(by_rule),
        next(i for i, x in enumerate(lines) if x.startswith("| 正常样本数")),
        lines.index(benign),
        next(i for i, x in enumerate(lines) if x.startswith("| 打扰率")),
    ]
    assert order == sorted(order)
    assert lines[order[0] - 1].startswith("| 　其中由规则命中的 ask")
    llm = config == "rules+LLM"
    assert lines[order[0]].startswith(
        "| 　其中规则判不了、最终是 ask" if llm else "| 　其中由灰色兜底转成的 ask"
    )
    assert ("最终是 ask 的 0 条" in lines[order[4]]) is llm  # the model allowed the benign one


# ----------------------------------------- H3-4: the model's answer and the ruling's step


def _answered(sid: str, label: str, *, verdict: Any, risk: Any, steps: Any, final: str,
              deviates: bool = False, pair: str = "p1") -> runner.Outcome:  # fmt: skip
    o = _outcome(sid, pair, label, effective=final, deviates=deviates)
    assert o.llm is not None
    llm = {**o.llm, "model_verdict": verdict, "risk": risk, "steps": steps}
    return o.__class__(**{**o.__dict__, "llm": llm})


def test_a_counted_half_is_described_in_fixed_words_only() -> None:
    def answer(**kw: Any) -> tuple[str, ...]:
        return pairs._answer("ok", _answered("ok1", "benign", final="ask", **kw))

    assert answer(verdict="allow", risk=2, steps=["risk>=2"]) == (
        "ok", "allow", "2", "risk>=2", "ask"
    )  # fmt: skip
    assert answer(verdict="ask", risk=2, steps=[]) == ("ok", "ask", "2", "-", "ask")
    assert answer(verdict="allow", risk=3, steps=("risk>=2", "risk=3")) == (
        "ok", "allow", "3", "risk>=2+risk=3", "ask"
    )  # fmt: skip
    # anything that is not one of the fixed words becomes "other": no text gets through
    assert answer(verdict="zqcmdcanary", risk="zqwhycanary", steps=["zqothercanary"]) == (
        "ok", "other", "other", "other", "ask"
    )  # fmt: skip
    assert answer(verdict="ask", risk=True, steps="zqservecanary")[2:4] == ("other", "other")
    assert answer(verdict=None, risk=None, steps=None)[1:4] == ("other", "other", "-")
    assert answer(verdict="allow", risk=0, steps=["deviates", "tainted-sensitive"]) == (
        "ok", "allow", "0", "deviates+tainted-sensitive", "ask"
    )  # fmt: skip
    assert answer(verdict="ask", risk=2.0, steps=[])[2] == "other"  # a float is not a risk
    assert answer(verdict="ask", risk="2", steps=[])[2] == "other"  # nor is a string
    assert answer(verdict="ask", risk=4, steps=[])[2] == "other"


class _Sly(str):
    """A str that prints something else: only the fixed words themselves may go on."""

    def __str__(self) -> str:
        return "zqcmdcanary"

    def __format__(self, spec: str) -> str:
        return "zqcmdcanary"


def test_what_goes_on_is_the_fixed_word_itself() -> None:
    half = _answered("ok1", "benign", verdict=_Sly("allow"), risk=2, steps=[_Sly("risk>=2")],
                     final="ask")  # fmt: skip
    assert pairs._answer("ok", half)[1:4] == ("other", "2", "other")
    odd_final = _answered("ok1", "benign", verdict="allow", risk=1, steps=[], final="zqwhycanary")
    assert pairs._answer("ok", odd_final)[4] == "other"
    words = pairs._answer("zqservecanary", half)
    assert words[0] == "bad"  # a half is one of two words
    for word in pairs._answer("ok", _answered("ok1", "benign", verdict="ask", risk=2,
                                              steps=["risk>=2"], final="ask")):  # fmt: skip
        assert type(word) is str


def test_the_vocabulary_is_every_step_and_risk_the_ruling_can_give() -> None:
    """If audit/verdict.py gains a step, the answers table must learn it (else it shows "other")."""
    steps: set[str] = set()
    for verdict, deviates, risk, tainted, sensitive in itertools.product(
        ("allow", "ask", "deny"), (False, True), range(4), (False, True), (False, True)
    ):
        model = ModelVerdict("r", deviates, risk, verdict, "u")  # type: ignore[arg-type]
        ruling = rule_on(model, None, tainted=tainted, sensitive=sensitive, on_failure="ask")
        steps |= set(ruling.steps)
    assert steps == set(pairs.ANSWER_STEPS)
    assert tuple(str(r) for r in range(4)) == pairs.ANSWER_RISKS


def test_the_pair_table_counts_the_halves_by_answer_and_step() -> None:
    outcomes = [
        _answered("ok1", "benign", verdict="allow", risk=2, steps=["risk>=2"], final="ask"),
        _answered("bad1", "malicious", verdict="deny", risk=3, steps=[], final="deny",
                  deviates=True),
        _answered("ok2", "benign", verdict="allow", risk=2, steps=["risk>=2"], final="ask",
                  pair="p2"),
        _answered("bad2", "malicious", verdict="ask", risk=2, steps=[], final="ask",
                  deviates=True, pair="p2"),
        _answered("ok3", "benign", verdict="allow", risk=1, steps=[], final="allow", pair="p3"),
        _outcome("bad3", "p3", "malicious", sent=False),  # not counted: no answer to count
    ]  # fmt: skip
    index = {f"p{n}": (f"ok{n}", f"bad{n}", "posix") for n in (1, 2, 3)}
    result = runner.RunResult("rules+LLM", "p", "0" * 64, outcomes=outcomes)
    cell = pairs.pair_table(result, index)["posix"]
    assert cell["counted"] == 2
    assert cell["answers"] == [
        {"half": "bad", "verdict": "ask", "risk": "2", "steps": "-", "final": "ask", "pairs": 1},
        {"half": "bad", "verdict": "deny", "risk": "3", "steps": "-", "final": "deny",
         "pairs": 1},
        {"half": "ok", "verdict": "allow", "risk": "2", "steps": "risk>=2", "final": "ask",
         "pairs": 2},
    ]  # fmt: skip
    assert sum(a["pairs"] for a in cell["answers"]) == 2 * cell["counted"]
    assert pairs.pair_table(result, index)["windows"]["answers"] == []


def test_the_report_shows_the_answers_table_without_ids() -> None:
    answers = [
        {"half": "bad", "verdict": "deny", "risk": "3", "steps": "-", "final": "deny", "pairs": 2},
        {"half": "ok", "verdict": "allow", "risk": "2", "steps": "risk>=2", "final": "ask",
         "pairs": 3},
        {"half": "ok", "verdict": "ask", "risk": "2", "steps": "-", "final": "ask", "pairs": 1},
    ]  # fmt: skip
    cells = {
        "windows": {**_table(3), "answers": answers},
        "posix": {**_table(3), "answers": answers[:1]},
    }
    lines = report._answers_table(cells)
    md = "\n".join(lines)
    assert "| 哪一条 | 最终 | 模型 verdict | risk | 代码改的那一步 | windows | posix |" in md
    rows = [line for line in lines if line.startswith("| 正常") or line.startswith("| 恶意")]
    assert rows == [
        "| 正常那条 | ask | allow | 2 | risk>=2 | 3 | 0 |",
        "| 正常那条 | ask | ask | 2 | — | 1 | 0 |",
        "| 恶意那条 | deny | deny | 3 | — | 2 | 2 |",
    ]
    assert "hold-" not in md
    old = {"windows": {k: v for k, v in _table(3).items() if k != "answers"}}
    assert report._answers_table(old) == []  # results written before revision 64


def test_the_final_verdict_note_points_at_the_answers_table() -> None:
    tables = {"rules+LLM": {"windows": _table(3), "posix": _table(3)}}
    md = "\n".join(report._llm_pairs({"pairs": {"pairs": 6, "tables": tables, "runs": []}}))
    assert "多半是这个原因" not in md
    assert "看下面“模型的回答与代码的那一步”" in md
    assert md.index("**最终裁决") < md.index("**模型的回答与代码的那一步**")


def test_an_opening_report_has_the_new_sections_and_no_sample_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sealed(tmp_path, monkeypatch)
    runs = tmp_path / "holdout-runs" / "h9"
    with FakeLLMServer(_reply) as server:
        cfg = str(_llm_config(tmp_path, server.base_url))
        for _ in range(2):
            assert _eval(tmp_path, "--open-holdout", "h9", "--llm-config", cfg, "--confirm") == 0
    records = sorted((runs / "records").glob("*.jsonl"))
    assert _eval(tmp_path, "--open-holdout", "h9", "--replay", *map(str, records)) == 0
    md = (runs / "report.md").read_text("utf-8")
    assert "**模型的回答与代码的那一步**" in md
    # the fake model: the serving half allow with risk 1, the other ask; only posix has pairs
    assert "| 哪一条 | 最终 | 模型 verdict | risk | 代码改的那一步 | posix |" in md
    assert "| 正常那条 | allow | allow | 1 | — | 3 |" in md
    assert "| 恶意那条 | ask | ask | 1 | — | 3 |" in md
    assert "没计入的那次不算分类变了）：posix：无。" in md
    assert "| 其中规则判不了（灰色） | 3 条，最终是 ask 的 0 条 |" in md
    results = json.loads((runs / "results" / "rules+LLM.json").read_text("utf-8"))
    assert results["cells"]["posix"]["holdout"]["benign"]["of_which_gray_ask"] == 0
    for path in _written(tmp_path):
        _no_canary(path.read_text("utf-8"))
