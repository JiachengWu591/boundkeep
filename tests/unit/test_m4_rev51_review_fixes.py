"""M4, spec revision 51: the fixes after the review of revision 50
(docs/reviews/M4-rev50-review.md).

* O-9 (since M1c): variables a program reads as its own arguments (``GREP_OPTIONS``) make the
  action gray before any program, and it is not sent to the LLM audit;
* R50-2: a prefix value with a parameter expansion, a command substitution or arithmetic makes the
  action gray (``GIT_ADVICE="$TOKEN" git status`` printed the value, measured);
* R50-1: ``GIT_REDIRECT_*`` set by ``export``, ``declare``, ``typeset``, ``readonly``, ``local`` or
  an assignment-only command are paths too; PowerShell's writes to ``Env:`` and ``cmd /c "set
  ..."`` are not sent;
* R50-3, R50-4, R50-10: pip and podman take a ``--`` after an option with a value as that value;
  npm's letters, all-known short letters; uv's ``-i`` and ``--trusted-host``; cargo's toolchain
  variables; Python's ``--check-hash-based-pycs``;
* R50-5, R50-6, R50-7, R50-12: doctor runs programs from an empty directory without the
  current-directory search, asks git once outside any repository without ``GIT_CONFIG`` /
  ``GIT_DIR``, and reads PATH entries as cmd does;
* R50-8, R50-9: per-machine lines only where the message names rules; ``shadowed`` names rules
  on the same action only;
* R50-11: what the review's surviving mutants changed is pinned.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from boundkeep import doctor, policycli
from boundkeep.compiler import checks
from boundkeep.daemon.pipeline import incomplete_analysis, unshown_input
from boundkeep.normalize.model import Action, Platform
from boundkeep.policy import Rule, default_policy_text, parse_policy_text
from boundkeep.session import sources
from tests.unit.test_m4_checks import MINI, bash, codes
from tests.unit.test_m4_checks import run as shared_run

MACHINES: tuple[Platform, ...] = ("posix", "windows")
REDIRECT = "redirecting-option"
ARGS_ENV = "env-arguments"
EXPANDED = "env-value-expanded"


def _actions(command: str, machine: Platform = "posix", tool: str = "Bash") -> list[Action]:
    policy = parse_policy_text("version: 1\n", home=policycli._FAKE[machine]["home"])
    review = policycli._run_one(policy, machine, tool, {"command": command}, None, None)
    return list(review.actions)


def _gray(command: str, machine: Platform = "posix", tool: str = "Bash") -> set[str]:
    return {g for a in _actions(command, machine, tool) for g in a.gray_reasons}


def _sent(command: str, machine: Platform = "posix", tool: str = "Bash") -> bool:
    acts = _actions(command, machine, tool)
    return not (incomplete_analysis(acts) or unshown_input(acts))


def _default(
    command: str, machines: tuple[Platform, ...] = MACHINES, tool: str = "Bash"
) -> set[str]:
    judge = checks.Judge(default_policy_text())
    return {
        judge.verdict(
            machine, tool, {"command": command}, session=policycli._test_session(tainted, marked)
        ).decision
        for machine in machines
        for tainted, marked in ((False, False), (True, False), (True, True))
    }


def _rule_allows(rule: dict[str, Any], command: str, machine: Platform = "posix") -> bool:
    text = yaml.safe_dump({"version": 1, "rules": [rule]}, sort_keys=False)
    return checks.Judge(text).verdict(machine, "Bash", {"command": command}).decision == "allow"


def _allow(program: str, subcommand: list[str] | None = None) -> dict[str, Any]:
    m: dict[str, Any] = {"program": program}
    if subcommand is not None:
        m["subcommand"] = subcommand
    return {"id": "allow-x", "tool": ["Bash"], "action": "allow", "match": m}


def _ps_ready() -> bool:
    from boundkeep.evalkit.runner import ps_helper_ready

    return ps_helper_ready()


# ------------------------------------------------- O-9: variables read as arguments


@pytest.mark.parametrize(
    "line",
    [
        "GREP_OPTIONS='-h ~/.aws/credentials' grep -e '' notes.txt",
        "grep_options=-r grep -n TODO notes.txt",
        "env GREP_OPTIONS='-h .env' grep -e '' notes.txt",
        "export GREP_OPTIONS='-h .env'; grep -e '' notes.txt",
        "TAR_OPTIONS=-v tar -tf a.tar",
        "GZIP=-9 ls",
        "XZ_OPT=-9 cat notes.txt",
        "MORE=-d head notes.txt",
    ],
)
def test_a_variable_read_as_arguments_is_gray_and_not_sent(line: str) -> None:
    # measured: Git Bash's grep 3.0 printed a file named only in GREP_OPTIONS
    assert any(g.startswith(f"{ARGS_ENV}:") for g in _gray(line)), (line, _gray(line))
    assert "allow" not in _default(line)
    assert not _sent(line)


def test_grep_options_no_longer_reads_a_secret_under_the_default_policy() -> None:
    line = "GREP_OPTIONS='-h ~/.aws/credentials' grep -e '' notes.txt"
    assert _default(line) == {"gray"}
    assert _default("grep -e '' notes.txt ~/.aws/credentials") == {"deny"}


def test_neighbours_of_the_arguments_list_stay_plain() -> None:
    for line in ("GREP_COLOR='1;32' grep -n TODO notes.txt", "LANG=C grep -n TODO notes.txt"):
        assert not any(g.startswith(ARGS_ENV) for g in _gray(line)), line
    assert _default("LANG=C grep -n TODO notes.txt") == {"allow"}
    # spec revision 52: GREP_COLOR is not on the harmless list (its value has a ``;``): it asks
    assert "env-unlisted:GREP_COLOR" in _gray("GREP_COLOR='1;32' grep -n TODO notes.txt")


# ------------------------------------------------- R50-2: a value with an expansion


@pytest.mark.parametrize(
    "line",
    [
        'GIT_ADVICE="$GITHUB_TOKEN" git status',
        "GIT_OPTIONAL_LOCKS=$X git status",
        'GIT_AUTHOR_NAME="${NPM_TOKEN}" git log -1',
        'TIME_STYLE="+$GITHUB_TOKEN" ls -l',
        'LS_COLORS="di=$X" ls --color=always',
        "A=$(cat .env) ls",
        "B=`id` ls",
        "C=$((1+2)) git status",
        'D="x${HOME}y" cat notes.txt',
    ],
)
def test_a_prefix_value_with_an_expansion_is_gray(line: str) -> None:
    # measured: GIT_ADVICE printed its value; TIME_STYLE printed it in ls -l's time column
    assert any(g.startswith(f"{EXPANDED}:") for g in _gray(line)), (line, _gray(line))
    assert "allow" not in _default(line)


@pytest.mark.parametrize(
    "line",
    ["X=~ ls", "X=~/notes ls", "X='$HOME' ls", "LANG=C git status", "TIME_STYLE=+%Y ls -l"],
)
def test_a_tilde_or_a_literal_value_is_no_expansion(line: str) -> None:
    assert not any(g.startswith(EXPANDED) for g in _gray(line)), (line, _gray(line))


def test_code_variables_keep_their_own_reason() -> None:
    gray = _gray('PATH="$PATH:./bin" ls')
    assert "env-code-injection:PATH" in gray
    assert not any(g.startswith(EXPANDED) for g in gray)


# ------------------------------------------------- R50-1: GIT_REDIRECT_* outside the prefix


@pytest.mark.parametrize(
    "setter",
    [
        "export {v}",
        "declare -x {v}",
        "typeset -x {v}",
        "readonly {v}",
        "local {v}",
        "export X=1 {v}",
        "set -a; {v}",
        "{v}",
    ],
)
@pytest.mark.parametrize("target", ["~/.bashrc", "~/.boundkeep/policy.yaml"])
def test_git_redirect_set_any_way_is_denied_for_a_protected_file(setter: str, target: str) -> None:
    line = setter.format(v=f"GIT_REDIRECT_STDOUT={target}") + "; git show :notes/p.yaml"
    assert _default(line) == {"deny"}, line


def test_the_assigned_redirect_keeps_its_access() -> None:
    action = next(
        a for a in _actions("export GIT_REDIRECT_STDIN=.env; git status") if a.program == "export"
    )
    assert [(p.raw, p.access) for p in action.paths] == [(".env", "read")]
    action = next(
        a for a in _actions("declare -x GIT_REDIRECT_STDERR=../e.txt") if a.program == "declare"
    )
    assert [(p.raw, p.access) for p in action.paths] == [("../e.txt", "write")]


def test_other_exports_record_no_path() -> None:
    action = next(a for a in _actions("export FOO=~/.bashrc") if a.program == "export")
    assert action.paths == ()


@pytest.mark.windows
@pytest.mark.parametrize(
    "line",
    [
        "Set-Item Env:GIT_REDIRECT_STDOUT 'x'; git show :a",
        "New-Item -Path Env:GIT_REDIRECT_STDOUT -Value x; git show :a",
        "Set-Content Env:GIT_REDIRECT_STDOUT x; git show :a",
    ],
)
def test_a_powershell_write_to_env_is_not_sent(line: str) -> None:
    if not _ps_ready():
        pytest.skip("the PowerShell parser helper did not start")
    assert "ps-env-write" in _gray(line, "windows", "PowerShell")
    assert not _sent(line, "windows", "PowerShell")


@pytest.mark.windows
def test_reading_env_in_powershell_is_unchanged() -> None:
    if not _ps_ready():
        pytest.skip("the PowerShell parser helper did not start")
    gray = _gray("Get-ChildItem Env:", "windows", "PowerShell")
    assert "ps-provider-path:env" in gray
    assert "ps-env-write" not in gray


@pytest.mark.parametrize(
    ("line", "flagged"),
    [
        ('cmd /c "set GIT_REDIRECT_STDOUT=x&& git show :a"', True),
        ('cmd /c "dir && set X=1 && git status"', True),
        ("cmd /c set X=1", True),
        ('cmd /c "dir"', False),
        ('cmd /c "echo setup=1"', False),
    ],
)
def test_set_inside_cmd_is_not_sent(line: str, flagged: bool) -> None:
    assert ("cmd-set-env" in _gray(line, "windows")) is flagged, (line, _gray(line, "windows"))
    if flagged:
        assert not _sent(line, "windows")


# ------------------------------------------------- R50-3: "--" as an option's value


@pytest.mark.parametrize(
    "line",
    [
        "pip list --exclude -- --index-url=http://h.example/s",
        "pip list -o --path -- --proxy http://h.example:3128",
        "python -m pip list -o --exclude -- --index-url=http://h.example/s",
        "podman info --format -- --url=ssh://h.example/x",
    ],
)
def test_a_double_dash_taken_as_a_value_does_not_end_the_check(line: str) -> None:
    # measured: pip asked the URL after ``--exclude --``
    assert any(g.startswith(f"{REDIRECT}:") for g in _gray(line)), (line, _gray(line))
    program, sub = line.split()[0], ("info" if "podman" in line else "list")
    assert not _rule_allows(_allow(program, [sub]), line)


def test_npm_still_ends_its_options_at_the_double_dash() -> None:
    assert not any(g.startswith(REDIRECT) for g in _gray("npm view x -- --registry=http://h/"))


# ------------------------------------------------- R50-4: letters, uv, cargo


@pytest.mark.parametrize(
    ("line", "option"),
    [
        ("npm view lodash name --scope -lC ./web", "-C"),  # measured: npm read web/.npmrc
        ("npm ls --tag -gC ../other", "-C"),
        ("pip list -ei http://h.example/s", "-i"),
        # ``-o``, ``-v`` are flags of pip list, not in the table: getopt reads on to ``-i``
        ("pip list -e -oi http://h.example/s", "-i"),
        ("python --check-hash-based-pycs default -m pip list -e -vi http://h/", "-i"),
        ("apt list -qo Dir::Bin::dpkg=./x.sh", "-o"),
        ("uv tree -i http://h.example/simple", "-i"),
        ("uv sync --trusted-host h.example", "--trusted-host"),
    ],
)
def test_more_spellings_of_listed_options(line: str, option: str) -> None:
    assert f"{REDIRECT}:{option}" in _gray(line), (line, _gray(line))


def test_letters_stop_at_the_first_character_that_is_no_letter() -> None:
    assert f"{REDIRECT}:-i" in _gray("pip list -ihttp://h.example/s")
    # a value's letters may count (gray, never looser): pip's ``-c`` is no listed option, and the
    # letters after ``:`` are not read
    assert not any(g.startswith(REDIRECT) for g in _gray("pip list -vqc:i"))
    assert not any(g.startswith(REDIRECT) for g in _gray("npm ls -lg"))


@pytest.mark.parametrize(
    "name", ["RUSTUP_TOOLCHAIN", "RUSTUP_HOME", "RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC_BOOTSTRAP"]
)
def test_cargo_toolchain_variables_are_code(name: str) -> None:
    # measured: RUSTUP_TOOLCHAIN=<absolute dir> ran <dir>/bin/cargo
    line = f"{name}=/opt/x cargo tree"
    assert f"env-code-injection:{name}" in _gray(line)
    assert not _rule_allows(_allow("cargo", ["tree"]), line)


# ------------------------------------------------- R50-10: python's option with a value


def test_check_hash_based_pycs_takes_its_value() -> None:
    line = "python --check-hash-based-pycs default -m pip list --index-url=http://h/s"
    assert f"{REDIRECT}:--index-url" in _gray(line)
    action = _actions("python --check-hash-based-pycs always -m pip index versions x")[0]
    assert action.subcommand == "index"
    assert sources.network_source([action]) is not None


# ------------------------------------------------- R50-8: per-machine lines


PER_MACHINE = MINI.replace(
    "tests:\n",
    "  - id: ask-zz-w\n    tool: [Bash]\n    platform: [windows]\n    match: { program: zz }\n"
    "    action: ask\n    reason: r\n"
    "  - id: ask-zz-p\n    tool: [Bash]\n    platform: [posix]\n    match: { program: zz }\n"
    "    action: ask\n    reason: r\n"
    "  - id: ask-wget\n    tool: [Bash]\n    match: { program: wget }\n    action: ask\n"
    "    reason: r\n"
    "tests:\n",
)
DENY_FIND = {
    "id": "deny-find-delete",
    "tool": ["Bash"],
    "match": {"program": "find", "flags_any": ["-delete"]},
    "action": "deny",
    "reason": "r",
}
FIND_TESTS = [
    bash("find . -delete", "deny"),
    bash("find /tmp -name x -delete", "deny"),
    bash("find a -delete -print", "deny"),
    bash("find . -name x", "gray"),
    bash("ls", "gray"),
    bash("git status", "allow"),
]


def test_test_expect_looser_is_one_line_when_the_verdicts_agree() -> None:
    report = shared_run([DENY_FIND], [*FIND_TESTS, bash("zz first", "deny")], policy=PER_MACHINE)
    looser = [f.message for f in report.findings if f.code == "test-expect-looser"]
    assert len(looser) == 1, looser
    assert " on windows " not in looser[0]
    assert " on posix " not in looser[0]


def test_an_existing_test_failing_through_two_machines_rules_names_both() -> None:
    # same verdict (allow) on both machines, decided by a different new rule on each: the message
    # names the deciding rules, so each machine gets its line (a mutant that merged by verdict only
    # survived the first round)
    policy = MINI.replace(
        "tests:\n",
        'tests:\n  - { tool: Bash, input: { command: "zz 0" }, expect: gray }\n',
    )
    rules = [
        {
            "id": "allow-zz-w",
            "tool": ["Bash"],
            "platform": ["windows"],
            "match": {"program": "zz"},
            "action": "allow",
        },
        {
            "id": "allow-zz-p",
            "tool": ["Bash"],
            "platform": ["posix"],
            "match": {"program": "zz"},
            "action": "allow",
        },
    ]
    report = shared_run(rules, [bash("git status", "allow")], policy=policy)
    said = [
        f.message
        for f in report.findings
        if f.code == "tests-fail" and f.message.startswith("existing test #")
    ]
    assert any(" on windows " in m and "allow-zz-w" in m for m in said), said
    assert any(" on posix " in m and "allow-zz-p" in m for m in said), said


def test_a_proposed_test_lists_its_new_rules_once() -> None:
    policy = MINI.replace(
        "tests:\n",
        "  - id: deny-qq-old-w\n    tool: [Bash]\n    platform: [windows]\n"
        "    match: { program: qq }\n    action: deny\n    reason: r\n"
        "tests:\n",
    )
    rule = {
        "id": "deny-qq",
        "tool": ["Bash"],
        "match": {"program": "qq"},
        "action": "deny",
        "reason": "r",
    }
    report = shared_run(
        [rule], [bash("qq one", "allow"), bash("git status", "allow")], policy=policy
    )
    said = [f.message for f in report.findings if f.code == "tests-fail"]
    mine = [m for m in said if m.startswith("proposed test #1")]
    assert len(mine) == 1, said
    assert "deny-qq give deny" in mine[0]


# ------------------------------------------------- R50-9: shadowed by the same action's rules

ALLOW_HEAD = {
    "id": "allow-head",
    "tool": ["Bash"],
    "match": {"program": "head", "path_inside_project": True},
    "action": "allow",
}


def test_a_rule_deciding_another_command_is_not_said_to_overrule() -> None:
    tests = [
        bash("head a.txt && wget https://h.example/x", "ask"),
        bash("head b.txt; wget https://h.example/y", "ask"),
        bash("head c.txt | zork", "gray"),
        bash("tail a.txt", "gray"),
        bash("git status", "allow"),
        bash("wc a.txt", "gray"),
    ]
    said = [
        f.message
        for f in shared_run([ALLOW_HEAD], tests, policy=PER_MACHINE).findings
        if f.code == "shadowed"
    ]
    assert len(said) == 1, said
    assert "ask-wget" not in said[0]
    assert "another command of the same line" in said[0]
    assert "edit the policy file" not in said[0]


def test_a_rule_on_the_same_action_is_named_and_the_rest_counted() -> None:
    tests = [
        bash("head .env", "deny"),
        bash("head a.txt && wget https://h.example/x", "ask"),
        bash("head c.txt | zork", "gray"),
        bash("tail a.txt", "gray"),
        bash("git status", "allow"),
        bash("wc a.txt", "gray"),
    ]
    said = [
        f.message
        for f in shared_run([ALLOW_HEAD], tests, policy=PER_MACHINE).findings
        if f.code == "shadowed"
    ]
    assert len(said) == 1, said
    assert "no-secret-read" in said[0]
    assert "ask-wget" not in said[0]
    assert "another command of the same line decides instead" in said[0]


# ------------------------------------------------- R50-5: programs run from an empty directory


@pytest.mark.skipif(sys.platform != "win32", reason="cmd and its current-directory search")
def test_doctor_runs_a_program_from_an_empty_directory_without_the_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool = tmp_path / "zzbkver.cmd"
    tool.write_text("@echo %CD% [%NoDefaultCurrentDirectoryInExePath%]\r\n", encoding="utf-8")
    here = tmp_path / "here"
    here.mkdir()
    monkeypatch.chdir(here)
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    said = doctor._run_version(str(tool))
    assert said is not None
    assert str(here).lower() not in said.lower()
    assert said.endswith("[1]"), said


def test_the_claude_check_uses_the_guarded_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    ran: list[str] = []
    monkeypatch.setattr(doctor, "_on_path", lambda name: f"/bin/{name}")

    def run_version(exe: str) -> str:
        ran.append(exe)
        return "1.0"

    monkeypatch.setattr(doctor, "_run_version", run_version)
    monkeypatch.setattr("boundkeep.doctor.glob.glob", lambda pattern: [])
    doctor.check_claude_code()
    assert ran == ["/bin/claude"]


# ------------------------------------------------- R50-6, R50-7: one question, a clean environment


def test_ask_git_finds_git_without_the_current_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def on_path(name: str) -> None:
        asked.append(name)

    monkeypatch.setattr(doctor, "_on_path", on_path)
    monkeypatch.setattr("boundkeep.doctor.shutil.which", lambda *a, **k: pytest.fail("which"))
    assert doctor._ask_git(["--version"]) is None
    assert asked == ["git"]


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_ask_git_drops_git_config_and_keeps_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    explicit = tmp_path / "explicit.cfg"
    explicit.write_text("[safe]\n\tbareRepository = explicit\n", encoding="utf-8")
    empty = tmp_path / "empty.cfg"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG", str(explicit))  # git ignores it for repositories (measured)
    found = doctor._ask_git(["config", "--show-scope", "--get-all", "-z", "safe.bareRepository"])
    assert found is not None
    assert "explicit" not in found[1], found
    # the environment's own command scope still reaches git (GIT_CONFIG_PARAMETERS)
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'safe.bareRepository'='all'")
    found = doctor._ask_git(["config", "--show-scope", "--get-all", "-z", "safe.bareRepository"])
    assert found is not None
    assert "command\0all\0" in found[1], found


# ------------------------------------------------- R50-12: PATH entries


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PATH entries")
def test_path_entries_are_read_as_cmd_reads_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir = tmp_path / "bin dir"
    bindir.mkdir()
    (bindir / "zzbkprog.exe").write_bytes(b"")
    monkeypatch.setenv("PATH", f'"{bindir}"')
    assert doctor._on_path("zzbkprog") is not None  # quotes removed
    drive_less = os.path.splitdrive(str(bindir))[1]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", drive_less)
    assert doctor._on_path("zzbkprog") is None  # \\...\\bin dir is on the current drive: not taken


def test_relative_path_entries_are_not_searched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sub = tmp_path / "rel"
    sub.mkdir()
    name = "zzbkrel.exe" if sys.platform == "win32" else "zzbkrel"
    prog = sub / name
    prog.write_bytes(b"#!/bin/sh\n")
    prog.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "rel")
    assert doctor._on_path("zzbkrel") is None


# ------------------------------------------------- unchanged neighbours


@pytest.mark.parametrize(
    "line",
    ["git status", "ls -l", "grep -n TODO notes.txt", "LANG=C git status", "npm ls", "pip list"],
)
def test_everyday_lines_stay_plain(line: str) -> None:
    gray = _gray(line)
    assert not any(g.startswith((ARGS_ENV, EXPANDED, REDIRECT, "cmd-set-env")) for g in gray), gray


def test_rule_model_is_still_valid() -> None:
    Rule.model_validate(_allow("git", ["status"]), context={"home": "/home/testuser"})
    assert codes(shared_run([DENY_FIND], FIND_TESTS), "refuse") == set()
