"""Revision 57 (PROJECT_SPEC.md §8.1): two more fixes after the online acceptance of M4.

* M4o-7: a long ``summary`` or ``impact`` no longer makes a proposal unusable. A backend's JSON has
  them cut (500 / 1000 characters, with a note) before it becomes YAML, the display says how long
  they were, and the tool schema asks for them as ``maxLength``. The strict YAML reader's 1024
  characters a value still hold for a pasted file.
* M4o-8: warning ``subcommand-unsupported`` when a rule names a subcommand for a program that
  reports none in any shell the rule covers (the normalizer is asked).

``docs/reports/M4-online.md`` has the runs these come from.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from boundkeep.audit.backends.base import PROPOSAL_SCHEMA
from boundkeep.compiler import checks, proposal
from tests.unit.test_m4_checks import MINI, bash, codes, make
from tests.unit.test_m4_command import Env, env, proposal_file  # noqa: F401 - the fixture

TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
CURL = {"id": "deny-curl", "tool": ["Bash"], "match": {"program": "curl"}, "action": "deny",
        "reason": "no curl"}  # fmt: skip


def _yaml(**top: Any) -> str:
    body = {"proposal": 1, **top, "rules": [CURL], "tests": []}
    return proposal.text_from_json(body)


# --------------------------------------------------------------------------- M4o-7: lengths


@pytest.mark.parametrize(
    ("key", "length"), [("summary", 501), ("summary", 1000), ("impact", 1000), ("impact", 1024)]
)
def test_a_long_summary_or_impact_is_read(key: str, length: int) -> None:
    rules = "\n".join(proposal.dump_rule(CURL, 2))
    text = f"proposal: 1\n{key}: {'x' * length}\nrules:\n{rules}\n"
    read = proposal.parse_proposal_text(text)
    assert getattr(read, key) == "x" * length


def test_a_value_longer_than_the_yaml_limit_is_still_refused_in_a_file() -> None:
    # the strict reader's hardening (1024 characters a value) is not touched
    text = f"proposal: 1\nsummary: {'x' * 1025}\nrules: []\n"
    with pytest.raises(proposal.ProposalError) as caught:
        proposal.parse_proposal_text(text)
    assert "a value is longer than 1024 characters" in str(caught.value)
    assert caught.value.code == "parse"


@pytest.mark.parametrize(
    ("key", "limit", "length"),
    [("summary", 500, 501), ("summary", 500, 3000), ("impact", 1000, 1001), ("impact", 1000, 9000)],
)
def test_a_backends_long_summary_or_impact_is_cut_with_a_note(
    key: str, limit: int, length: int
) -> None:
    text = _yaml(**{key: "w" * length})
    read = proposal.parse_proposal_text(text)
    value = getattr(read, key)
    assert len(value) <= limit
    assert value.endswith(f" [cut by boundkeep: {length} characters]")
    assert value.startswith("w" * (limit - 60))
    assert read.rule_ids == ("deny-curl",)


@pytest.mark.parametrize(("key", "limit"), [("summary", 500), ("impact", 1000)])
def test_a_summary_or_impact_at_the_limit_is_not_cut(key: str, limit: int) -> None:
    read = proposal.parse_proposal_text(_yaml(**{key: "w" * limit}))
    assert getattr(read, key) == "w" * limit


def test_the_limits_are_the_proposal_modules() -> None:
    assert proposal.MAX_SUMMARY_CHARS == 500
    assert proposal.MAX_IMPACT_CHARS == 1000


@pytest.mark.parametrize(
    "before",
    [
        100,  # kept whole
        455,  # the cut (at 465) would halve it: the scanner would not see what is left
        700,  # past the cut, within the margin
    ],
)
def test_a_long_summary_with_a_secret_is_not_cut_and_is_refused_whole(before: int) -> None:
    summary = "x" * before + " " + TOKEN + " " + "y" * (880 - before)
    assert len(summary) <= 1024  # the strict reader's limit: the secret check is what refuses
    text = proposal.text_from_json({"proposal": 1, "summary": summary, "rules": [CURL]})
    assert TOKEN in text
    with pytest.raises(proposal.ProposalError) as caught:
        proposal.parse_proposal_text(text)
    assert caught.value.code == "secret"
    assert "ghp_" not in str(caught.value)


def test_a_secret_far_past_the_cut_is_cut_away() -> None:
    summary = "x" * 2000 + " " + TOKEN + " " + "y" * 100
    text = proposal.text_from_json({"proposal": 1, "summary": summary, "rules": [CURL]})
    assert "ghp_" not in text
    read = proposal.parse_proposal_text(text)
    assert read.summary is not None
    assert read.summary.endswith(f" [cut by boundkeep: {len(summary)} characters]")


def test_a_cut_at_the_scanners_own_limit_still_happens() -> None:
    # find_secret fails closed past 4096 characters; only the window is scanned
    read = proposal.parse_proposal_text(_yaml(summary="w" * 10_000))
    assert read.summary is not None
    assert read.summary.endswith(" [cut by boundkeep: 10000 characters]")


def test_the_tool_schema_asks_for_the_lengths() -> None:
    props = PROPOSAL_SCHEMA["properties"]
    assert isinstance(props, dict)
    assert props["summary"]["maxLength"] == proposal.MAX_SUMMARY_CHARS
    assert props["impact"]["maxLength"] == proposal.MAX_IMPACT_CHARS


def test_summary_and_impact_must_still_be_text() -> None:
    for key in ("summary", "impact"):
        text = f"proposal: 1\n{key}: [a]\nrules:\n" + "\n".join(proposal.dump_rule(CURL, 2))
        with pytest.raises(proposal.ProposalError) as caught:
            proposal.parse_proposal_text(text + "\n")
        assert f"'{key}' must be text" in str(caught.value)


CURL_TESTS = [
    bash("curl https://x.example", "deny"),
    bash("curl -s https://pypi.org/simple", "deny"),
    bash("curl -o out.txt https://x.example/a", "deny"),
    bash("wget https://x.example", "gray"),
    bash("git status", "allow"),
    bash("echo curl", "gray"),
]


def test_the_display_says_how_long_a_cut_text_was(env: Env) -> None:  # noqa: F811 - the fixture
    path = proposal_file(env, [CURL], CURL_TESTS, summary="s" * 700, impact="i" * 900)
    code, out, _ = env.run("check", path)
    assert code == 0
    lines = out.splitlines()
    summary = "summary (the proposer's words, not verified): "
    assert summary + "s" * 297 + "... (700 characters in all)" in lines
    impact = "impact (the proposer's words, not verified): "
    assert impact + "i" * 597 + "... (900 characters in all)" in lines


def test_the_display_of_a_short_text_has_no_note(env: Env) -> None:  # noqa: F811 - the fixture
    code, out, _ = env.run("check", proposal_file(env, [CURL], CURL_TESTS, summary="no curl"))
    assert code == 0
    assert "summary (the proposer's words, not verified): no curl\n" in out


def test_the_display_gives_the_length_the_backend_sent(env: Env) -> None:  # noqa: F811 - the fixture
    path = env.tmp / "cut.yaml"
    body = {"proposal": 1, "summary": "s" * 3000, "rules": [CURL], "tests": CURL_TESTS}
    path.write_text(proposal.text_from_json(body), encoding="utf-8")
    code, out, _ = env.run("check", str(path))
    assert code == 0
    summary = next(x for x in out.splitlines() if x.startswith("summary ("))
    assert summary.endswith("(3000 characters in all)")


def test_a_backend_answer_with_a_long_summary_is_checked_not_refused(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from boundkeep.audit.backends.fake import FakeBackend
    from boundkeep.compiler import command

    answer = json.dumps({"proposal": 1, "summary": "z" * 800, "rules": [CURL], "tests": CURL_TESTS})
    fake = FakeBackend([answer])
    monkeypatch.setattr(command, "build_proposer", lambda _llm: (fake, None))
    saved = env.tmp / "saved.yaml"
    code, out, err = env.run("add", "never run curl", "--dry-run", "--out", str(saved))
    assert code == 0, err
    assert "== result: no refusal" in out
    assert "(800 characters in all)" in out
    assert "[cut by boundkeep: 800 characters]" in saved.read_text("utf-8")


# --------------------------------------------------------------------------- M4o-8: subcommands


def _rule(rule_id: str, programs: list[str], sub: list[str], **extra: Any) -> dict[str, Any]:
    return {
        "id": rule_id,
        "match": {"program": programs, "subcommand": sub},
        "action": "deny",
        "reason": "r",
        **extra,
    }


def _check(rules: list[dict[str, Any]], tests: list[dict[str, Any]], ps: bool) -> checks.Report:
    return checks.check(MINI, make(rules, tests), source="t", ps_ready=ps, note="n")


def _sub_warnings(report: checks.Report) -> list[str]:
    return [f.message for f in report.findings if f.code == "subcommand-unsupported"]


TF_TESTS = [
    bash("terraform apply", "deny"),
    bash("terraform destroy -auto-approve", "deny"),
    bash("terraform apply -auto-approve", "deny"),
    bash("terraform plan", "gray"),
    bash("terraform init", "gray"),
    bash("git status", "allow"),
]


def test_a_subcommand_for_a_program_without_any_is_named() -> None:
    rule = _rule("deny-tf", ["terraform"], ["apply", "destroy"], tool=["Bash"])
    report = _check([rule], TF_TESTS, ps=False)
    [message] = _sub_warnings(report)
    assert "rule 'deny-tf' names a subcommand for terraform" in message
    assert "boundkeep reads no subcommand for terraform (Bash)" in message
    assert "a rule can only name the program as a whole" in message
    # a warning: the refusal is the old one (the rule matches no test)
    assert "subcommand-unsupported" in codes(report, "warn")
    assert "subcommand-unsupported" not in codes(report, "refuse")
    assert "tests-few" in codes(report, "refuse")


@pytest.mark.parametrize(
    ("program", "sub"), [("git", "push"), ("npm", "publish"), ("docker", "push"), ("pnpm", "add")]
)
def test_a_program_that_reports_subcommands_gets_no_warning(program: str, sub: str) -> None:
    rule = _rule("deny-x", [program], [sub], tool=["Bash"])
    assert _sub_warnings(_check([rule], [], ps=False)) == []


def test_only_the_program_without_subcommands_is_named() -> None:
    rule = _rule("ask-publish", ["npm", "terraform"], ["publish"], tool=["Bash"])
    rule["action"] = "ask"
    tests = [
        bash("npm publish", "ask"),
        bash("npm publish --tag beta", "ask"),
        bash("npm publish ./pkg", "ask"),
        bash("npm test", "gray"),
        bash("npm install", "gray"),
        bash("git status", "allow"),
    ]
    report = _check([rule], tests, ps=False)
    [message] = _sub_warnings(report)
    assert "for terraform" in message
    assert "npm" not in message
    assert not report.refused, report.findings  # the npm part works: only a warning


def test_a_rule_without_subcommand_gets_no_warning() -> None:
    rule = {"id": "deny-tf", "tool": ["Bash"], "match": {"program": "terraform"},
            "action": "deny", "reason": "r"}  # fmt: skip
    assert _sub_warnings(_check([rule], [], ps=False)) == []


def test_a_rule_for_file_tools_only_is_not_asked_about() -> None:
    rule = _rule("deny-tf", ["terraform"], ["apply"], tool=["Read"])
    assert _sub_warnings(_check([rule], [], ps=False)) == []


def test_without_the_powershell_parser_a_rule_covering_powershell_is_not_judged() -> None:
    # reg and net report subcommands in PowerShell only: Bash alone would be a false warning
    for tool in (None, ["Bash", "PowerShell"], ["PowerShell"], ["Power*"]):
        extra = {} if tool is None else {"tool": tool}
        rule = _rule("deny-reg", ["reg"], ["add"], **extra)
        assert _sub_warnings(_check([rule], [], ps=False)) == [], tool


def test_bash_alone_is_judged_for_reg() -> None:
    rule = _rule("deny-reg", ["reg"], ["add"], tool=["Bash"])
    [message] = _sub_warnings(_check([rule], [], ps=False))
    assert "for reg (Bash)" in message


@pytest.mark.windows
def test_with_the_powershell_parser_every_covered_shell_is_asked() -> None:
    from boundkeep.evalkit.runner import ps_helper_ready

    if not ps_helper_ready():
        pytest.skip("the PowerShell parser helper did not start")
    [message] = _sub_warnings(_check([_rule("deny-tf", ["terraform"], ["apply"])], [], ps=True))
    assert "for terraform (Bash, PowerShell)" in message
    # reported in PowerShell: no warning for a rule that covers it
    for rule in (
        _rule("deny-reg", ["reg"], ["add"]),
        _rule("deny-net", ["net"], ["user"], tool=["PowerShell"]),
        _rule("ask-sc", ["sc"], ["query"], tool=["PowerShell"]),  # sc is Set-Content; sc.exe
    ):
        assert _sub_warnings(_check([rule], [], ps=True)) == [], rule["id"]
    [message] = _sub_warnings(
        _check([_rule("deny-reg", ["reg"], ["add"], tool=["Bash"])], [], True)
    )
    assert "for reg (Bash)" in message
