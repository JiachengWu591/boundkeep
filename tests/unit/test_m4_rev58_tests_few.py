"""Revision 58 (PROJECT_SPEC.md §8.1, check 10; M4o-3 in docs/reports/M4-online.md).

``tests-few`` refuses only an allow rule with fewer than 3 tests it matches or 3 it does not. An
ask or deny rule merges strictest-wins and cannot loosen the gate: it is refused only when it
matches none of its tests (nothing shows it matches anything), and with at least one, fewer than
3 and 3 is a warning. In the online runs ``tests-few`` was the most frequent refusal, mostly of
such stricter rules (the companion asks of check 11 above all).
"""

from __future__ import annotations

from typing import Any

import pytest

from boundkeep.compiler import checks
from tests.unit.test_m4_acceptance_fixes import (
    ASK_MARKED,
    ASK_TAINTED,
    MARKED_TESTS,
    NPM_ALLOW,
    NPM_TESTS,
    TAINTED_TESTS,
    findings,
)
from tests.unit.test_m4_checks import CURL_DENY, CURL_TESTS, MINI, bash, read, run
from tests.unit.test_m4_command import Env, env, proposal_file  # noqa: F401 - the fixture

CURL_ASK = CURL_DENY | {"id": "ask-curl", "action": "ask"}
HITS = CURL_TESTS[:3]  # curl ...: the rule matches
MISSES = CURL_TESTS[3:]  # wget, git status, echo curl: it does not


def as_ask(tests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [t | {"expect": "ask"} if t["expect"] == "deny" else t for t in tests]


def rule_for(action: str) -> dict[str, Any]:
    return CURL_DENY if action == "deny" else CURL_ASK


def expected_for(action: str, tests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return tests if action == "deny" else as_ask(tests)


def few(report: checks.Report) -> list[checks.Finding]:
    return [f for f in report.findings if f.code == "tests-few"]


# --------------------------------------------------------------------------- ask and deny


@pytest.mark.parametrize("action", ["deny", "ask"])
@pytest.mark.parametrize(
    ("tests", "counts"),
    [
        (HITS[:1] + MISSES, "has 1 test(s) it matches and 3 it does not match"),
        (HITS[:2] + MISSES, "has 2 test(s) it matches and 3 it does not match"),
        (HITS + MISSES[:2], "has 3 test(s) it matches and 2 it does not match"),
        (HITS + MISSES[:0], "has 3 test(s) it matches and 0 it does not match"),
        (HITS[:1], "has 1 test(s) it matches and 0 it does not match"),
    ],
)
def test_a_stricter_rule_with_few_tests_is_written_with_a_warning(
    action: str, tests: list[dict[str, Any]], counts: str
) -> None:
    report = run([rule_for(action)], expected_for(action, tests))
    assert not report.refused, report.findings
    found = few(report)
    assert [f.level for f in found] == ["warn"]
    rule_id = rule_for(action)["id"]
    assert found[0].message.startswith(f"rule '{rule_id}' ({action}) {counts};")
    assert "read the rule and the replay" in found[0].message
    assert "an allow rule would be refused" in found[0].message
    assert report.new_text is not None
    assert f"id: {rule_id}" in report.added_rules_text


@pytest.mark.parametrize("action", ["deny", "ask"])
@pytest.mark.parametrize("tests", [MISSES, MISSES[:1], []], ids=["3-misses", "1-miss", "none"])
def test_a_stricter_rule_that_matches_none_of_its_tests_is_still_refused(
    action: str, tests: list[dict[str, Any]]
) -> None:
    report = run([rule_for(action)], expected_for(action, tests))
    assert report.refused
    found = few(report)
    assert [f.level for f in found] == ["refuse"]
    rule_id = rule_for(action)["id"]
    assert found[0].message.startswith(
        f"rule '{rule_id}' ({action}) matches none of its tests ({len(tests)} it does not match)"
    )
    assert "nothing shows it matches anything" in found[0].message
    assert report.new_text is None


@pytest.mark.parametrize("action", ["deny", "ask"])
def test_a_stricter_rule_with_three_and_three_gets_no_tests_few(action: str) -> None:
    report = run([rule_for(action)], expected_for(action, CURL_TESTS))
    assert not report.refused, report.findings
    assert few(report) == []


def test_each_stricter_rule_is_counted_on_its_own() -> None:
    # one rule with enough tests, one with few, one with none: only the last is refused
    wget = {
        "id": "deny-wget",
        "tool": ["Bash"],
        "match": {"program": "wget"},
        "action": "deny",
        "reason": "no wget",
    }
    scp = {
        "id": "ask-scp",
        "tool": ["Bash"],
        "match": {"program": "scp"},
        "action": "ask",
        "reason": "scp",
    }
    tests = [*CURL_TESTS[:3], bash("git status", "allow"), bash("echo curl", "gray")]
    tests += [bash("wget https://x.example", "deny")]
    report = run([CURL_DENY, wget, scp], tests)
    by_rule = {f.message.split("'")[1]: f.level for f in few(report)}
    # deny-curl: 3 tests it matches, 3 it does not (wget among them): nothing
    assert by_rule == {"deny-wget": "warn", "ask-scp": "refuse"}


def test_a_powershell_rule_whose_tests_were_all_skipped_is_refused() -> None:
    # no PowerShell parser (``run`` passes ps_ready=False): skipped tests do not count, so nothing
    # shows the rule matches anything
    rule = {
        "id": "deny-iwr",
        "tool": ["PowerShell"],
        "match": {"program": "Invoke-WebRequest"},
        "action": "deny",
        "reason": "no downloads",
    }
    tests = [
        {"tool": "PowerShell", "input": {"command": c}, "expect": e}
        for c, e in [
            ("Invoke-WebRequest https://x.example", "deny"),
            ("iwr https://x.example", "deny"),
            ("Get-Date", "allow"),
        ]
    ]
    report = run([rule], tests)
    assert report.skipped_powershell > 0
    assert [f.level for f in few(report)] == ["refuse"]
    assert "matches none of its tests (0 it does not match)" in few(report)[0].message


# --------------------------------------------------------------------------- allow: unchanged

ALLOW_ENV_EXAMPLE = {
    "id": "allow-env-example",
    "tool": ["Read"],
    "match": {"path_glob": ["**/.env.example"], "path_inside_project": True},
    "action": "allow",
}
ENV_HITS = [read(".env.example", "allow"), read("a/.env.example", "allow")]
ENV_HITS += [read("b/c/.env.example", "allow")]
ENV_MISSES = [read("README.md", "allow"), read(".env", "deny"), read("env.example", "allow")]


@pytest.mark.parametrize(
    ("tests", "counts"),
    [
        (ENV_HITS[:2] + ENV_MISSES, "has 2 test(s) it matches and 3 it does not match"),
        (ENV_HITS + ENV_MISSES[:2], "has 3 test(s) it matches and 2 it does not match"),
        (ENV_MISSES, "has 0 test(s) it matches and 3 it does not match"),
    ],
)
def test_an_allow_rule_still_needs_three_and_three(
    tests: list[dict[str, Any]], counts: str
) -> None:
    report = run([ALLOW_ENV_EXAMPLE], tests)
    assert report.refused
    found = few(report)
    assert [f.level for f in found] == ["refuse"]
    assert found[0].message.startswith(f"rule 'allow-env-example' {counts};")
    assert "at least 3 and 3 are needed for an allow rule" in found[0].message


def test_an_allow_rule_with_three_and_three_gets_no_tests_few() -> None:
    report = run([ALLOW_ENV_EXAMPLE], ENV_HITS + ENV_MISSES)
    assert not report.refused, report.findings
    assert few(report) == []


# --------------------------------------------------------------------------- check 11


def test_companions_with_one_test_each_are_a_warning_not_a_refusal() -> None:
    # the online run's "npm test 不用问我": the allow had its tests, the companion asks did not
    tests = [*NPM_TESTS, TAINTED_TESTS[0], MARKED_TESTS[0]]
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], tests)
    assert not report.refused, report.findings
    assert findings(report, "allow-after-untrusted") == []
    found = few(report)
    assert {f.level for f in found} == {"warn"}
    assert sorted(f.message.split("'")[1] for f in found) == [
        "ask-npm-test-after-untrusted",
        "ask-npm-test-in-marked-project",
    ]
    assert report.companions["allow-npm-test"]  # the companions took over all the same


def test_a_companion_without_a_test_of_its_situation_is_still_refused() -> None:
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], [*NPM_TESTS, *MARKED_TESTS])
    assert report.refused
    refused = [f for f in few(report) if f.level == "refuse"]
    assert len(refused) == 1
    assert refused[0].message.startswith(
        "rule 'ask-npm-test-after-untrusted' (ask) matches none of its tests"
    )


def test_the_allow_of_a_companion_pair_still_needs_three_and_three() -> None:
    # two near misses for the allow (its tainted and marked tests are tests it matches: a rule
    # matches whatever the verdict); its companions have plenty of both
    tests = [*NPM_TESTS[:5], *TAINTED_TESTS, *MARKED_TESTS]
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], tests)
    assert report.refused
    refused = [f for f in few(report) if f.level == "refuse"]
    assert [f.message.split("'")[1] for f in refused] == ["allow-npm-test"]


# --------------------------------------------------------------------------- the command


def test_check_shows_the_warning_and_apply_writes_after_yes(env: Env) -> None:  # noqa: F811 - the fixture
    path = proposal_file(env, [CURL_DENY], HITS[:2] + MISSES)
    code, out, _ = env.run("check", path)
    assert code == 0
    assert "WARNING [tests-few] rule 'deny-curl' (deny) has 2 test(s) it matches" in out
    assert "== rules to add" in out
    assert "== result: no refusal" in out
    assert env.policy.read_text("utf-8") == MINI
    env.answers.append("yes")
    code, out, err = env.run("check", path, "--apply")
    assert code == 0, err
    assert "written:" in out
    assert "id: deny-curl" in env.policy.read_text("utf-8")


def test_check_refuses_a_stricter_rule_that_matches_nothing(env: Env) -> None:  # noqa: F811 - the fixture
    env.answers.append("yes")
    code, out, _ = env.run("check", proposal_file(env, [CURL_DENY], MISSES), "--apply")
    assert code == 1
    assert "REFUSED [tests-few] rule 'deny-curl' (deny) matches none of its tests" in out
    assert env.answers == ["yes"]  # never asked
    assert env.policy.read_text("utf-8") == MINI
