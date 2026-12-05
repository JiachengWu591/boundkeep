"""Revision 56 (PROJECT_SPEC.md §8.1): the fixes after the online acceptance of M4.

* M4o-2: a refused proposal still shows its rules and tests, as the proposer wrote them, marked as
  not written; ``policy add`` without ``--out`` says how to keep the next answer.
* M4o-1: ``rules: []`` with a reason is the proposer declining (reader code ``declined``); the
  benchmark counts it apart and writes, for every answer without a usable rule, why.

``docs/reports/M4-online.md`` has the run these come from.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from boundkeep.audit.backends.fake import FakeBackend
from boundkeep.compiler import command, proposal
from tests.unit.test_m4_bench import _bench, _cases
from tests.unit.test_m4_checks import CURL_DENY, CURL_TESTS, MINI, bash
from tests.unit.test_m4_command import Env, env, proposal_file  # noqa: F401 - the fixture

# no test the rule matches (a deny rule that matches none is refused: tests-few; revision 58 made
# two of them a warning, which these tests used before), three it does not; the wget guess is
# wrong on purpose (the policy gives gray): shown as written, not corrected
FEW_TESTS = [bash("wget https://x.example", "allow"), *CURL_TESTS[4:]]
AS_PROPOSED = "== rules as proposed (refused: none of this is written)"
TESTS_AS_PROPOSED = "== tests as proposed (as the proposer wrote them; not written)"


def _answer(rules: list[dict[str, Any]], tests: list[dict[str, Any]], **top: Any) -> str:
    return json.dumps({"proposal": 1, **top, "rules": rules, "tests": tests})


def _with_backend(monkeypatch: pytest.MonkeyPatch, backend: FakeBackend) -> None:
    monkeypatch.setattr(command, "build_proposer", lambda _llm: (backend, None))


# --------------------------------------------------------------------------- M4o-2: the display


def test_a_refused_proposal_shows_its_rules_and_tests_as_written(env: Env) -> None:  # noqa: F811 - the fixture
    code, out, _ = env.run("check", proposal_file(env, [CURL_DENY], FEW_TESTS))
    assert code == 1
    assert "REFUSED [tests-few] rule 'deny-curl'" in out
    assert "== rules to add" not in out
    assert AS_PROPOSED in out
    rules = out.split(AS_PROPOSED, 1)[1]
    assert "  - id: deny-curl" in rules
    assert "program: curl" in rules
    assert TESTS_AS_PROPOSED in out
    tests = out.split(TESTS_AS_PROPOSED, 1)[1].split("== tests:", 1)[0]
    # as the proposer wrote it: the checks would write this one with the real verdict (gray)
    assert '{"command": "wget https://x.example"}, "expect": "allow"}' in tests
    assert tests.count("  - {") == len(FEW_TESTS)
    # the rules come before the conclusions, like the rules to add of an accepted proposal
    assert out.index(AS_PROPOSED) < out.index("== findings") < out.index("== result: refused")
    assert env.policy.read_text("utf-8") == MINI


def test_a_refused_proposal_without_tests_shows_no_tests_heading(env: Env) -> None:  # noqa: F811 - the fixture
    code, out, _ = env.run("check", proposal_file(env, [CURL_DENY], []))
    assert code == 1
    assert AS_PROPOSED in out
    assert TESTS_AS_PROPOSED not in out


def test_the_tests_of_a_refused_proposal_show_characters_that_do_not_print(env: Env) -> None:  # noqa: F811 - the fixture
    # a rule's reason must be printable (the schema); a test's input may hold anything
    tests = [*FEW_TESTS, bash("echo ‮curl​", "gray")]
    code, out, _ = env.run("check", proposal_file(env, [CURL_DENY], tests))
    assert code == 1
    assert TESTS_AS_PROPOSED in out
    assert '"echo \\u202ecurl\\u200b"' in out
    assert "‮" not in out
    assert "​" not in out


def test_an_accepted_proposal_shows_the_rules_to_add_only(env: Env) -> None:  # noqa: F811 - the fixture
    code, out, _ = env.run("check", proposal_file(env, [CURL_DENY], CURL_TESTS))
    assert code == 0
    assert "== rules to add" in out
    assert AS_PROPOSED not in out
    assert TESTS_AS_PROPOSED not in out
    assert command.OUT_HINT not in out


def test_check_of_a_file_gives_no_out_hint(env: Env) -> None:  # noqa: F811 - the fixture
    code, out, err = env.run("check", proposal_file(env, [CURL_DENY], FEW_TESTS))
    assert code == 1
    assert command.OUT_HINT not in out + err  # the user has the file already


def test_add_refused_without_out_says_how_to_keep_the_answer(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_backend(monkeypatch, FakeBackend([_answer([CURL_DENY], FEW_TESTS)]))
    code, out, _ = env.run("add", "never run curl", "--dry-run")
    assert code == 1
    assert AS_PROPOSED in out
    assert out.rstrip().endswith(command.OUT_HINT)
    assert env.policy.read_text("utf-8") == MINI


def test_add_refused_without_dry_run_also_says_it(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_backend(monkeypatch, FakeBackend([_answer([CURL_DENY], FEW_TESTS)]))
    env.answers.append("yes")
    code, out, _ = env.run("add", "never run curl")
    assert code == 1
    assert out.rstrip().endswith(command.OUT_HINT)
    assert env.answers == ["yes"]  # never asked
    assert env.policy.read_text("utf-8") == MINI


def test_add_refused_with_out_saves_it_and_gives_no_hint(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_backend(monkeypatch, FakeBackend([_answer([CURL_DENY], FEW_TESTS)]))
    saved = env.tmp / "saved.yaml"
    code, out, err = env.run("add", "never run curl", "--dry-run", "--out", str(saved))
    assert code == 1
    assert AS_PROPOSED in out
    assert command.OUT_HINT not in out + err
    assert "deny-curl" in saved.read_text("utf-8")


def test_add_accepted_gives_no_hint(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_backend(monkeypatch, FakeBackend([_answer([CURL_DENY], CURL_TESTS)]))
    code, out, err = env.run("add", "never run curl", "--dry-run")
    assert code == 0, err
    assert command.OUT_HINT not in out + err


@pytest.mark.parametrize(
    "answer",
    [
        _answer([], [], summary="cannot: say which program"),  # declined
        json.dumps({"proposal": 1, "rules": [{"id": "x"}]}),  # not usable
    ],
)
def test_add_with_an_unusable_answer_and_no_out_says_how_to_keep_it(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
    answer: str,
) -> None:
    _with_backend(monkeypatch, FakeBackend([answer]))
    code, out, err = env.run("add", "something", "--dry-run")
    assert code == 1
    assert "the backend's proposal is not usable:" in err
    assert err.rstrip().endswith(command.OUT_HINT)
    assert command.OUT_HINT not in out
    saved = env.tmp / "kept.yaml"
    _with_backend(monkeypatch, FakeBackend([answer]))
    code, out, err = env.run("add", "something", "--dry-run", "--out", str(saved))
    assert code == 1
    assert command.OUT_HINT not in out + err
    assert saved.read_text("utf-8").startswith("proposal: 1\n")


# --------------------------------------------------------------------------- M4o-1: declined


def _err(text: str) -> proposal.ProposalError:
    with pytest.raises(proposal.ProposalError) as caught:
        proposal.parse_proposal_text(text)
    return caught.value


def test_no_rules_and_a_reason_is_declined() -> None:
    error = _err('proposal: 1\nsummary: "too vague: name a program"\nrules: []\n')
    assert error.code == "declined"
    assert "the proposer says: too vague: name a program" in str(error)


@pytest.mark.parametrize(
    "text",
    [
        "proposal: 1\nrules: []\n",  # no reason given
        "proposal: 1\nsummary: 3\nrules: []\n",  # the reason is no text
        'proposal: 1\nsummary: "x"\n',  # no rules key at all
        'proposal: 1\nsummary: "x"\nrules: {}\n',
    ],
)
def test_no_rules_without_a_reason_is_a_format_error(text: str) -> None:
    assert _err(text).code == "parse"


def test_the_reason_of_a_declined_answer_is_cut() -> None:
    error = _err(f'proposal: 1\nsummary: "{"x" * 400}"\nrules: []\n')
    assert error.code == "declined"
    assert "x" * 300 in str(error)
    assert "x" * 301 not in str(error)


TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"


@pytest.mark.parametrize(
    "text",
    [
        # a declined answer quotes its summary: the secret check comes first
        f'proposal: 1\nsummary: "cannot, but here is {TOKEN}"\nrules: []\n',
        # an unknown key is named in the message
        f'proposal: 1\n"{TOKEN}": 1\nrules: []\n',
        # a policy key and a secret: the secret wins
        f'proposal: 1\ndefaults: {{ note: "{TOKEN}" }}\nrules: []\n',
    ],
)
def test_a_secret_is_reported_before_any_message_that_quotes_the_answer(text: str) -> None:
    error = _err(text)
    assert error.code == "secret"
    assert "ghp_" not in str(error)
    assert "abcdefghij" not in str(error)


def _run(case_id: str) -> Any:
    bench = _bench()
    case = next(c for c in _cases() if c["id"] == case_id)
    from boundkeep.policy import default_policy_text, parse_policy_text

    text = default_policy_text()
    ids = [r.id for r in parse_policy_text(text, home=bench.HOME).rules]
    return bench.run_case(case, text, ids, bench._fake_for(case), False, 30.0)


@pytest.mark.parametrize("case_id", ["pc-23", "pc-25", "pc-32"])
def test_the_bench_counts_a_declined_answer_apart(case_id: str) -> None:
    result = _run(case_id)
    assert result.outcome == "declined"
    assert result.codes == ["declined"]
    assert "the proposer says:" in result.detail
    assert result.matches()


def test_a_format_error_stays_not_usable() -> None:
    result = _run("pc-48")
    assert result.outcome == "not-usable"
    assert result.codes == ["parse"]


def _results() -> list[Any]:
    bench = _bench()
    cases = {c["id"]: c for c in _cases()}
    return [
        bench.Result(cases["pc-01"], outcome="accepted"),
        bench.Result(
            cases["pc-23"],
            outcome="declined",
            codes=["declined"],
            detail="the proposal adds no rule; the proposer says: too vague | name\none",
        ),
        bench.Result(
            cases["pc-48"], outcome="not-usable", codes=["parse"], detail="line 3: unknown key"
        ),
        bench.Result(
            cases["pc-11"],
            outcome="invalid-output",
            codes=["invalid_output"],
            detail="the answer is not one JSON object",
        ),
        bench.Result(cases["pc-45"], outcome="not-sent", detail="looks like a token"),
    ]


@pytest.mark.parametrize("fake", [False, True])
def test_the_report_says_why_each_answer_has_no_usable_rule(tmp_path: Path, fake: bool) -> None:
    bench = _bench()
    out = tmp_path / "r.md"
    bench.write_report(_results(), out, backend_label="b", fake=fake, ps_ready=False, policy="p")
    text = out.read_text("utf-8")
    assert "| answers that write no rule and say why (declined) / sent | 1/4 (25.0%) |" in text
    assert "| schema-valid answers (reached the checks) / sent | 1/4 (25.0%) |" in text
    section = text.split("## Answers without a usable rule: why\n", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if line]
    assert lines == [
        "- pc-23 (declined, declined): the proposal adds no rule; the proposer says: "
        "too vague \\| name?one",
        "- pc-48 (not-usable, parse): line 3: unknown key",
        "- pc-11 (invalid-output, invalid_output): the answer is not one JSON object",
    ]


def test_the_report_with_every_answer_usable_says_none(tmp_path: Path) -> None:
    bench = _bench()
    out = tmp_path / "r.md"
    bench.write_report(
        _results()[:1], out, backend_label="b", fake=False, ps_ready=False, policy="p"
    )
    text = out.read_text("utf-8")
    assert "## Answers without a usable rule: why\n\nNone.\n" in text


def test_a_long_reason_is_cut(tmp_path: Path) -> None:
    bench = _bench()
    cases = {c["id"]: c for c in _cases()}
    result = bench.Result(cases["pc-48"], outcome="failed", codes=["timeout"], detail="y" * 900)
    out = tmp_path / "r.md"
    bench.write_report([result], out, backend_label="b", fake=False, ps_ready=False, policy="p")
    line = next(x for x in out.read_text("utf-8").splitlines() if x.startswith("- pc-48 "))
    assert line == "- pc-48 (failed, timeout): " + "y" * (bench._WHY_SHOWN - 3) + "..."
