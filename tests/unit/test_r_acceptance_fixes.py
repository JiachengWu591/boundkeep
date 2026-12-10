"""Three findings of the 0.1.0 acceptance in a real Claude Code (docs/manual-acceptance-r.md),
spec revision 69.

R-A1: a rule's own reason reaches the hook output whole. Each reason part was cut at 100
characters, so 7 default rules (5 strict) were shown cut ("...change the ga..."); the policy schema
already holds a reason to 300. Text the agent controls (gray reasons, program names, the program
named in the taint step's reason) is still cut at 80.

R-A2: uninstall says that open sessions stop running the hooks by themselves. It told the user to
restart them; measured with CLI 2.1.335, an open session stops calling the hooks within a second.

README: a project-level install protects only sessions opened in that folder.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from boundkeep import protocol
from boundkeep.daemon import pipeline
from boundkeep.policy import Policy, Verdict, default_policy_text, parse_policy_text
from boundkeep.policy.schema import MAX_REASON_CHARS
from boundkeep.session.facts import tainted_facts
from tests.conftest import REPO_ROOT

PROJECT = "E:\\proj"
HOME = "C:\\Users\\bob"
POLICIES = ("default", "strict")


def _rules(name: str) -> list[dict[str, Any]]:
    data = yaml.safe_load((REPO_ROOT / "policies" / f"{name}.yaml").read_text(encoding="utf-8"))
    return [rule for rule in data["rules"] if rule.get("reason")]


def _reason(name: str, rule_id: str) -> str:
    (rule,) = [rule for rule in _rules(name) if rule["id"] == rule_id]
    return str(rule["reason"])


@pytest.fixture(scope="module")
def policy() -> Policy:
    return parse_policy_text(default_policy_text(), home=HOME)


def _decide(command: str, policy: Policy) -> pipeline.Decision:
    return pipeline.decide(
        "pre",
        {
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": PROJECT,
            "project_dir": PROJECT,
        },
        mode="enforce",
        policy=policy,
        policy_error=None,
        platform="windows",
        env={"USERPROFILE": HOME},
        home=HOME,
    )


# --- R-A1 ---------------------------------------------------------------------------------------


def test_a_reason_part_is_as_long_as_the_schema_allows_a_rule_reason() -> None:
    assert pipeline.PART_CHARS == MAX_REASON_CHARS == 300
    assert pipeline.GRAY_PART_CHARS == 80
    assert pipeline.MAX_REASON_CHARS == 600


@pytest.mark.parametrize("name", POLICIES)
def test_every_shipped_rule_reason_is_shown_whole(name: str) -> None:
    rules = _rules(name)
    assert rules
    for rule in rules:
        assert pipeline._text((rule["reason"],)) == rule["reason"], rule["id"]


@pytest.mark.parametrize("name", POLICIES)
def test_the_rules_the_acceptance_saw_cut_are_long_ones(name: str) -> None:
    # the finding: these were over 100 characters and came out cut
    longest = max(len(rule["reason"]) for rule in _rules(name))
    assert longest > 100
    assert len(_reason(name, "deny-boundkeep-state-commands")) > 100


def test_the_deny_the_acceptance_saw_cut_now_carries_the_whole_reason(policy: Policy) -> None:
    decision = _decide("boundkeep mode audit-only", policy)
    assert decision.decision == protocol.DECISION_DENY
    whole = _reason("default", "deny-boundkeep-state-commands")
    assert decision.reason == f"boundkeep (deny-boundkeep-state-commands): {whole}"
    assert "..." not in decision.reason


def test_several_long_rule_reasons_are_still_capped_as_a_whole() -> None:
    verdict = Verdict(
        "deny", tuple(f"r{i} " + "z" * 290 for i in range(4)), ("a", "b", "c", "d"), ()
    )
    _decision, reason, _by = pipeline._from_verdict(verdict, parse_policy_text("version: 1\n"))
    why = reason.split("): ", 1)[1]
    assert len(why) == pipeline.MAX_REASON_CHARS
    assert why.endswith("...")


def test_a_gray_reason_the_agent_wrote_is_still_cut_at_80(policy: Policy) -> None:
    decision = _decide("git zz" + "q" * 400, policy)
    assert decision.decision == protocol.DECISION_ASK
    part = decision.reason.split("this action (", 1)[1].split("); asking", 1)[0]
    assert part.startswith("git-unknown-subcommand:zzq")
    assert len(part) == pipeline.GRAY_PART_CHARS
    assert part.endswith("...")


def test_the_program_named_by_the_taint_step_is_cut_at_80(
    policy: Policy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pipeline, "sensitive_action", lambda actions, policy: True)
    program = "curl" + "w" * 500  # a network source is the program name the agent typed
    harmless = Verdict("allow", (), (pipeline.HARMLESS_ID,), ())
    stepped = pipeline.taint_step(harmless, (), tainted_facts((program,)), policy)
    assert stepped.decision == "ask"
    _decision, reason, _by = pipeline._from_verdict(stepped, policy)
    assert "w" * 80 not in reason
    assert "w" * 60 in reason
    assert "and this action is sensitive" in reason  # the rest of the reason is not lost


# --- R-A2 ---------------------------------------------------------------------------------------


@pytest.mark.e2e
def test_uninstall_says_open_sessions_lose_the_hooks_by_themselves(tmp_path: Path) -> None:
    from tests.e2e.test_cli_flow import Machine

    machine = Machine(tmp_path)
    assert machine.init().returncode == 0
    done = machine.cli("uninstall", "--project-dir", str(machine.project))
    assert done.returncode == 0, done.stdout + done.stderr
    assert "without a restart" in done.stdout
    assert "no longer protected" in done.stdout
    assert "Restart open" not in done.stdout


# --- README -------------------------------------------------------------------------------------


def test_the_readme_says_what_a_project_install_leaves_out() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "the parent folder included, runs with no boundkeep hooks at all" in readme
    assert "boundkeep init --scope user" in readme
