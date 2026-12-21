"""Built-in rules and rules of the policy with the same name (spec revision 70, section 7).

Until 0.1.0 a policy rule called ``protect-guard-code`` kept the built-in rule of that name out of
the running policy, whatever it said: an unrelated rule turned the protection of boundkeep's own
code from a deny into an ask.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

import boundkeep
from boundkeep import doctor, shortcut
from boundkeep import paths as bk_paths
from boundkeep.compiler import checks
from boundkeep.compiler.proposal import parse_proposal_text
from boundkeep.daemon import pipeline
from boundkeep.policy import Policy
from boundkeep.policy.loader import default_policy_text, parse_policy_text
from boundkeep.policy.schema import BUILTIN_RULE_IDS

PKG = os.path.dirname(os.path.abspath(boundkeep.__file__))


@pytest.fixture
def bk_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "bk-home"
    monkeypatch.setenv(bk_paths.HOME_ENV, str(home))
    return home


def _policy(rule_id: str, action: str = "ask") -> Policy:
    reason = "reason: 'mine'" if action != "allow" else "reason: ''"
    return parse_policy_text(
        "version: 1\nmode: enforce\nrules:\n"
        f"  - id: {rule_id}\n    match: {{program: [harmless-thing]}}\n"
        f"    action: {action}\n    {reason}\n",
        home=os.path.expanduser("~"),
    )


def _verdict(policy: Policy, tool: str, tool_input: dict[str, Any], cwd: Path) -> Any:
    payload = {
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": str(cwd),
        "project_dir": str(cwd),
    }
    return pipeline.review(payload, policy, env=os.environ, home=os.path.expanduser("~")).verdict


@pytest.mark.parametrize("action", ["ask", "allow", "deny"])
def test_a_policy_rule_with_the_name_does_not_replace_the_guard(
    action: str, bk_home: Path, tmp_path: Path
) -> None:
    policy = _policy("protect-guard-code", action)
    guarded, error = pipeline.runtime_policy_checked(policy, os.environ, None)
    assert error is None
    target = {"file_path": os.path.join(PKG, "hook_main.py"), "content": "x"}
    verdict = _verdict(guarded, "Write", target, tmp_path)
    assert (verdict.decision, verdict.rule_ids) == ("deny", ("protect-guard-code",))
    # the user's own rule is still there too
    assert sum(r.id == "protect-guard-code" for r in guarded.rules) == 2


def test_every_built_in_rule_survives_its_name_being_taken(
    bk_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ask-desktop-launchers exists only where the system names a desktop and a start menu (a
    # Windows machine; not GitHub's Ubuntu runners): give it two, so every platform has the rule
    folders = (str(tmp_path / "Desktop"), str(tmp_path / "Start Menu"))
    monkeypatch.setattr(shortcut, "desktop_and_menu", lambda: folders)
    env = {**os.environ, "CLAUDE_CONFIG_DIR": str(tmp_path / "cfg")}
    plain, _ = pipeline.runtime_policy_checked(_policy("other-rule"), env, None)
    builtin = [r for r in plain.rules if r.id != "other-rule"]
    no_rule = {"no-console-port", "command-too-large", "harmless-tool", "taint-step"}
    assert {r.id for r in builtin} == BUILTIN_RULE_IDS - no_rule
    for rule in builtin:
        taken, _ = pipeline.runtime_policy_checked(_policy(rule.id), env, None)
        assert rule in taken.rules, rule.id


def test_extending_twice_adds_nothing(bk_home: Path) -> None:
    once, _ = pipeline.runtime_policy_checked(_policy("protect-guard-dirs"), os.environ, None)
    twice, _ = pipeline.runtime_policy_checked(once, os.environ, None)
    assert twice == once


@pytest.mark.parametrize(
    ("tool", "key", "value"),
    [
        ("Read", "file_path", "{home}/console.key"),
        ("Grep", "path", "{home}/console.key"),
        ("Bash", "command", "cat {posix}/console.key"),
        ("Bash", "command", "cp {posix}/console.key x"),
        ("Bash", "command", "cat ~/.boundkeep/console.key"),
        ("Bash", "command", "ln {posix}/console.key x"),
        ("Bash", "command", "grep -r . {posix}"),
    ],
)
def test_the_console_key_cannot_be_read(
    tool: str, key: str, value: str, bk_home: Path, tmp_path: Path
) -> None:
    bk_home.mkdir()
    (bk_home / "console.key").write_text("k", encoding="utf-8")
    guarded, _ = pipeline.runtime_policy_checked(_policy("other-rule"), os.environ, None)
    text = value.format(home=str(bk_home), posix=bk_home.as_posix())
    data = {key: text, **({"pattern": "x"} if tool == "Grep" else {})}
    assert _verdict(guarded, tool, data, tmp_path).decision == "deny"


def test_a_file_of_another_name_in_the_home_is_not_the_key(bk_home: Path, tmp_path: Path) -> None:
    guarded, _ = pipeline.runtime_policy_checked(_policy("other-rule"), os.environ, None)
    verdict = _verdict(guarded, "Read", {"file_path": str(bk_home / "endpoint.json")}, tmp_path)
    assert "no-console-key-read" not in verdict.rule_ids


def _proposal(rule_id: str) -> Any:
    return parse_proposal_text(
        "proposal: 1\nsummary: s\nimpact: i\nrules:\n"
        f"  - id: {rule_id}\n    match: {{program: [curl]}}\n    action: deny\n"
        "    reason: 'no'\ntests:\n"
        "  - {tool: Bash, input: {command: 'curl https://a.example'}, expect: deny}\n"
    )


@pytest.mark.parametrize("rule_id", sorted(BUILTIN_RULE_IDS))
def test_a_proposal_may_not_take_a_built_in_name(rule_id: str) -> None:
    report = checks.check(
        default_policy_text(),
        _proposal(rule_id),
        source="file",
        ps_ready=False,
        note="# n",
    )
    assert report.refused
    assert report.new_text is None
    assert any("built-in rules" in f.message and rule_id in f.message for f in report.findings)


def test_doctor_asks_to_rename(bk_home: Path) -> None:
    bk_home.mkdir()
    text = (
        "version: 1\nmode: enforce\nrules:\n  - id: {}\n    match: {{program: [x]}}\n"
        "    action: ask\n    reason: 'r'\n"
    )
    path = Path(bk_paths.policy_file(str(bk_home)))
    path.write_text(text.format("protect-guard-dirs"), encoding="utf-8")
    found = doctor.check_policy(str(bk_home))
    assert [(c.name, c.status) for c in found] == [("policy", doctor.WARN)]
    assert "protect-guard-dirs" in found[0].detail
    path.write_text(text.format("my-guard-dirs"), encoding="utf-8")
    assert [c.status for c in doctor.check_policy(str(bk_home))] == [doctor.OK]


def test_the_default_policies_use_no_built_in_name() -> None:
    for name in ("default.yaml", "strict.yaml"):
        path = Path(__file__).parents[2] / "policies" / name
        policy = parse_policy_text(path.read_text(encoding="utf-8"), home=os.path.expanduser("~"))
        assert not {r.id for r in policy.rules} & BUILTIN_RULE_IDS
