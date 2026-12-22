"""What the two READMEs tell a reader to type or paste does what they say: the example rules and the
LLM block load and have the effect described, the commands exist with those options, and the links
of the Chinese one lead somewhere."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

import pytest

from boundkeep import cli, protocol
from boundkeep.daemon import pipeline
from boundkeep.policy import Policy, default_policy_text, parse_policy_text
from tests.conftest import REPO_ROOT

READMES = ("README.md", "README.zh-CN.md")
PROJECT = "E:\\proj"
HOME = "C:\\Users\\bob"


def _text(name: str) -> str:
    return (REPO_ROOT / name).read_text(encoding="utf-8").replace("\r\n", "\n")


def _blocks(name: str, *languages: str) -> list[str]:
    """The fenced blocks written in one of ``languages`` ("" for a fence that names none)."""
    found: list[str] = []
    inside: list[str] | None = None
    for line in _text(name).splitlines(keepends=True):
        if not line.startswith("```"):
            if inside is not None:
                inside.append(line)
        elif inside is None:
            inside, language = [], line[3:].strip()
        else:
            if language in languages:
                found.append("".join(inside))
            inside = None
    return found


def _with_rules(block: str) -> str:
    shipped = default_policy_text().replace("\r\n", "\n")
    assert shipped.count("\nrules:\n") == 1  # "below the line rules:" names one place
    return shipped.replace("\nrules:\n", "\nrules:\n" + block, 1)


def _ask(policy: Policy, command: str) -> tuple[str, str]:
    decision = pipeline.decide(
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
    return decision.decision, decision.reason


@pytest.mark.parametrize("name", READMES)
def test_the_example_rules_do_what_the_readme_says(name: str) -> None:
    rules, _backend, _scan = _blocks(name, "yaml")
    shipped = parse_policy_text(default_policy_text(), home=HOME)
    policy = parse_policy_text(_with_rules(rules), home=HOME)
    for command in ("docker ps", "docker push acme/app"):
        assert _ask(shipped, command)[0] == protocol.DECISION_ASK
    assert _ask(policy, "docker ps")[0] == protocol.DECISION_NONE
    assert _ask(policy, "docker push acme/app") == (
        protocol.DECISION_DENY,
        "boundkeep (my-no-docker-push): images are pushed by CI only",
    )


@pytest.mark.parametrize("name", READMES)
def test_an_allow_rule_does_not_lift_a_shipped_deny(name: str) -> None:
    rules, _backend, _scan = _blocks(name, "yaml")
    more = (
        '  - id: my-env\n    tool: [Bash]\n    match: {path_glob: ["**/.env"]}\n    action: allow\n'
    )
    policy = parse_policy_text(_with_rules(rules + more), home=HOME)
    decision, reason = _ask(policy, "cat .env")
    assert decision == protocol.DECISION_DENY
    assert reason.startswith("boundkeep (no-secret-read): ")


def test_a_subcommand_of_terraform_never_matches_and_the_program_alone_does() -> None:
    rule = "  - id: my-tf\n    match: {{program: terraform{}}}\n    action: deny\n    reason: no\n"
    with_subcommand = parse_policy_text(_with_rules(rule.format(", subcommand: apply")), home=HOME)
    alone = parse_policy_text(_with_rules(rule.format("")), home=HOME)
    assert _ask(with_subcommand, "terraform apply")[0] == protocol.DECISION_ASK
    assert _ask(alone, "terraform apply")[0] == protocol.DECISION_DENY


@pytest.mark.parametrize("name", READMES)
def test_the_llm_block_loads_where_the_readme_puts_it(name: str) -> None:
    _rules, backend, _scan = _blocks(name, "yaml")
    shipped = default_policy_text().replace("\r\n", "\n")
    assert len(re.findall(r"^  backend: none\b", shipped, re.M)) == 1
    changed = re.sub(
        r"^  backend: none\b.*\n",
        lambda _m: "  backend: openai_compatible\n" + backend,
        shipped,
        flags=re.M,
    )
    settings = parse_policy_text(changed, home=HOME).llm_audit
    assert settings.backend == "openai_compatible"
    assert settings.openai_compatible is not None
    assert settings.openai_compatible.api_key_env == "BOUNDKEEP_LLM_API_KEY"
    assert settings.openai_compatible.model == "deepseek-flash"


@pytest.mark.parametrize("name", READMES)
def test_the_content_scan_block_loads_at_the_end_of_the_policy(name: str) -> None:
    _rules, _backend, scan = _blocks(name, "yaml")
    settings = parse_policy_text(default_policy_text() + "\n" + scan, home=HOME).content_scan
    assert (settings.enabled, settings.variant, settings.threshold) == (True, "fp32", 0.9)
    assert not parse_policy_text(default_policy_text(), home=HOME).content_scan.enabled


@pytest.mark.parametrize("name", READMES)
def test_the_example_event_can_be_explained(
    name: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (example,) = _blocks(name, "json")
    assert set(json.loads(example)) == {"tool_name", "tool_input", "cwd"}
    event, policy = tmp_path / "event.json", tmp_path / "policy.yaml"
    event.write_text(example, encoding="utf-8")
    policy.write_text(default_policy_text(), encoding="utf-8")
    home = ["--home", str(tmp_path / "home")]
    assert cli.main([*home, "explain", "--policy", str(policy), str(event)]) == 0
    assert "docker ps" in capsys.readouterr().out


def _commands(name: str) -> list[str]:
    fenced = "".join(_blocks(name, "", "powershell"))
    # at the start of the line: the demo's output holds indented sentences about boundkeep
    lines = [line for line in fenced.splitlines() if line.startswith("boundkeep ")]
    return [line.split(" #")[0].split(" | ")[0].strip() for line in lines]


@pytest.mark.parametrize("name", READMES)
def test_the_commands_exist_with_those_options(name: str) -> None:
    commands = _commands(name)
    assert len(commands) >= 5
    parser = cli.build_parser()
    for command in commands:
        argv = shlex.split(command.replace("\\", "/"))[1:]
        try:
            parser.parse_args(argv)
        except SystemExit:
            pytest.fail(f"{name}: {command!r} is not a command")


def _anchors(name: str) -> set[str]:
    headings = re.findall(
        r"^#+ (.*)$", re.sub(r"^```.*?^```$", "", _text(name), flags=re.M | re.S), re.M
    )
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in headings}


@pytest.mark.parametrize("name", READMES)
def test_the_links_lead_somewhere(name: str) -> None:
    links = re.findall(r"\]\(([^)\s]+)\)", _text(name))
    assert links
    for link in links:
        here = "https://github.com/JiachengWu591/boundkeep/blob/main/"
        target, _, anchor = link.removeprefix(here).partition("#")
        if "://" in target:
            continue
        assert not target or (REPO_ROOT / target).exists(), link
        if anchor:
            assert anchor in _anchors(target or name), link
