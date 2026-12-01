"""M4, spec revision 50: the fixes after the review of revision 49
(docs/reviews/M4-rev49-review.md).

* O-7, O-8 (outside revision 49's scope, since M1c): git's environment variables before git are
  judged by a harmless list (``GIT_TEST_FSMONITOR=<cmd> git status`` ran the command,
  ``GIT_REDIRECT_STDOUT=<path> git show :f`` wrote anywhere; the default policy allowed both);
  ``GIT_TEST_FSMONITOR`` is code and ``GIT_REDIRECT_*`` are paths before any program;
* R49-3: options before a ``--`` that precedes the subcommand are looked at;
* R49-4: the list of redirecting options is compared with the words as written (a flag the table
  took for value-taking hid the next option), npm's single-dash long options, ``-C``,
  ``--@scope:registry``; pip's ``--isolated`` is a flag;
* R49-5: ``python -m pip`` gets pip's judgements;
* R49-6: Windows' home variables and cargo's compiler variables;
* R49-7: prefixes only for programs that take them, exact options are no prefix, ``conda list -c``;
* R49-1: ``--config-env=pager.<cmd>=<NAME>`` is gray;
* R49-12: the second reading behind an unknown option also when the first moves code;
* R49-11: ``rsync`` with a subcommand, ``git request-pull`` and ``git maintenance``;
* R49-8, R49-14: ``tests-fail`` per machine when the rules differ, both lines of an existing test,
  ``shadowed`` when no rule is stricter;
* R49-9, R49-10: doctor asks git in two places, reads the ``command`` scope and ``-z`` output,
  compares as written, and never runs a program from the current directory;
* R49-13: what the review's surviving mutants changed is pinned.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from boundkeep import doctor, policycli
from boundkeep.compiler import checks
from boundkeep.normalize.model import Action, Platform
from boundkeep.policy import Rule, default_policy_text, parse_policy_text
from boundkeep.session import sources
from tests.unit.test_m4_checks import MINI, bash, codes
from tests.unit.test_m4_checks import run as shared_run

MACHINES: tuple[Platform, ...] = ("posix", "windows")
VALUED = "option-value-before-subcommand"
UNKNOWN = "unknown-option-before-subcommand"
REDIRECT = "redirecting-option"
GIT_ENV = "git-env-unlisted"


def _actions(command: str, machine: Platform = "posix", tool: str = "Bash") -> list[Action]:
    policy = parse_policy_text("version: 1\n", home=policycli._FAKE[machine]["home"])
    review = policycli._run_one(policy, machine, tool, {"command": command}, None, None)
    return list(review.actions)


def _one(command: str, machine: Platform = "posix", tool: str = "Bash") -> Action:
    actions = _actions(command, machine, tool)
    assert len(actions) == 1, command
    return actions[0]


def _gray(command: str, machine: Platform = "posix") -> tuple[str, ...]:
    return _one(command, machine).gray_reasons


def _of(command: str, program: str) -> Action:
    """The action of ``program`` (a code variable's value is an action of its own)."""
    (action,) = [a for a in _actions(command) if a.program == program]
    return action


def _default(command: str, machines: tuple[Platform, ...] = MACHINES) -> set[str]:
    """The default policy's verdicts: the given fake machines, a fresh, a tainted and a marked
    session."""
    judge = checks.Judge(default_policy_text())
    return {
        judge.verdict(
            machine, "Bash", {"command": command}, session=policycli._test_session(tainted, marked)
        ).decision
        for machine in machines
        for tainted, marked in ((False, False), (True, False), (True, True))
    }


def _rule_allows(rule: dict[str, Any], command: str, machine: Platform = "posix") -> bool:
    import yaml

    text = yaml.safe_dump({"version": 1, "rules": [rule]}, sort_keys=False)
    judge = checks.Judge(text)
    return judge.verdict(machine, "Bash", {"command": command}).decision == "allow"


def _allow(program: str, subcommand: list[str] | None = None, **match: Any) -> dict[str, Any]:
    m: dict[str, Any] = {"program": program, **match}
    if subcommand is not None:
        m["subcommand"] = subcommand
    return {"id": "allow-x", "tool": ["Bash"], "action": "allow", "match": m}


def _syntax(rule: dict[str, Any]) -> set[str]:
    model = Rule.model_validate(rule, context={"home": "/home/testuser"})
    report = checks.Report(source="t")
    checks._syntactic(model, report, checks.ProgramProbe(False))
    return codes(report, "refuse")


# ------------------------------------------------- O-8: GIT_REDIRECT_* are paths


@pytest.mark.parametrize(
    "target",
    ["~/.boundkeep/policy.yaml", "~/.bashrc", ".claude/settings.json", "~/.ssh/authorized_keys"],
)
def test_git_writing_its_output_to_a_protected_file_is_denied(target: str) -> None:
    # Git for Windows writes its standard output to GIT_REDIRECT_STDOUT (measured, review O-8):
    # the same as ``git show :f > TARGET``, which the default policy denies
    line = f"GIT_REDIRECT_STDOUT={target} git show :notes/p.yaml"
    assert _default(line) == {"deny"}, line
    assert _default(f"git show :notes/p.yaml > {target}") == {"deny"}


def test_the_redirect_variables_are_paths_with_their_access() -> None:
    for name, access in (
        ("GIT_REDIRECT_STDOUT", "write"),
        ("git_redirect_stderr", "write"),
        ("GIT_REDIRECT_STDIN", "read"),
    ):
        for machine in MACHINES:
            action = _one(f"{name}=notes/x.txt git status", machine)
            mine = [p for p in action.paths if p.raw.endswith("notes/x.txt")]
            assert [p.access for p in mine] == [access], (name, machine, action.paths)


def test_a_redirect_variable_counts_before_any_program() -> None:
    # git is the child of many programs (npm, pre-commit ...): the path is recorded for all
    assert _default("GIT_REDIRECT_STDOUT=~/.bashrc npm test") == {"deny"}
    action = _one("GIT_REDIRECT_STDERR=../outside.txt make")
    assert any(p.access == "write" and p.raw == "../outside.txt" for p in action.paths)


def test_a_redirect_inside_the_project_is_still_gray_for_git() -> None:
    # not on the harmless list: a rule for ``git show`` does not take it
    line = "GIT_REDIRECT_STDOUT=notes/out.txt git show HEAD:README.md"
    assert f"{GIT_ENV}:GIT_REDIRECT_STDOUT" in _gray(line)
    assert "allow" not in _default(line)


# ------------------------------------------------- O-7 and the harmless list


@pytest.mark.parametrize(
    "line",
    [
        "GIT_TEST_FSMONITOR='sh tools/mark.sh' git status",
        "GIT_TEST_FSMONITOR='sh tools/mark.sh' git diff --stat",
        "git_test_fsmonitor=tools/mark.sh git status --short",
        "GIT_TEST_FSMONITOR=x npm test",
    ],
)
def test_git_test_fsmonitor_is_code(line: str) -> None:
    action = _actions(line)[0]
    assert "exec" in action.risk_tags, line
    assert any(r.startswith("env-code-injection:") for r in action.gray_reasons), line
    assert "allow" not in _default(line)


@pytest.mark.parametrize(
    "name",
    [
        "GIT_SSL_NO_VERIFY",
        "GIT_CEILING_DIRECTORIES",
        "GIT_ATTR_SOURCE",
        "GIT_SHALLOW_FILE",
        "GIT_GRAFT_FILE",
        "GIT_LITERAL_PATHSPECS",
        "GIT_ICASE_PATHSPECS",
        "GIT_TEST_SOMETHING_NEW",
        "Git_Whatever",
    ],
)
def test_other_git_variables_before_git_are_gray(name: str) -> None:
    line = f"{name}=1 git status"
    assert f"{GIT_ENV}:{name}" in _gray(line), line
    assert _default(line) != {"allow"}
    assert not _rule_allows(_allow("git", ["status"]), line)


@pytest.mark.parametrize(
    "name",
    [
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_AUTHOR_DATE",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "GIT_COMMITTER_DATE",
        "GIT_OPTIONAL_LOCKS",
        "GIT_TERMINAL_PROMPT",
        "GIT_PAGER_IN_USE",
        "GIT_FLUSH",
        "GIT_MERGE_VERBOSITY",
        "GIT_MERGE_AUTOEDIT",
        "GIT_PROGRESS_DELAY",
        "GIT_ADVICE",
        "GIT_NO_LAZY_FETCH",
        "GIT_DEFAULT_HASH",
    ],
)
def test_the_harmless_git_variables_change_nothing(name: str) -> None:
    line = f"{name}=0 git status"
    assert _gray(line) == (), line
    assert _default(line) == {"allow"}


def test_variables_judged_as_code_keep_their_own_reason() -> None:
    for name in ("GIT_SSH_COMMAND", "GIT_DIR", "GIT_CONFIG_GLOBAL", "GIT_TRACE", "GIT_PAGER"):
        gray = _of(f"{name}=x git status", "git").gray_reasons
        assert f"env-code-injection:{name}" in gray, name
        assert not any(r.startswith(GIT_ENV) for r in gray), name


def test_git_variables_before_another_program_are_not_this_list() -> None:
    # option C of the review was not chosen: before ``ls`` the list does not apply
    assert _gray("GIT_SSL_NO_VERIFY=1 ls") == ()


# ------------------------------------------------- R49-3: "--" before the subcommand


@pytest.mark.parametrize(
    ("line", "program", "sub", "option"),
    [
        ("npm -C web -- view lodash name", "npm", "view", "-C"),
        ("npm --userconfig=./rc -- ls", "npm", "ls", "--userconfig"),
        ("dnf --enablerepo=evil -- list", "dnf", "list", "--enablerepo"),
        ("cargo -C ../o -- tree", "cargo", "tree", "-C"),
        ("docker --context other -- images", "docker", "images", "--context"),
    ],
)
def test_options_before_a_double_dash_still_stand_before_the_subcommand(
    line: str, program: str, sub: str, option: str
) -> None:
    action = _one(line)
    assert action.subcommand == sub, line
    assert f"{VALUED}:{option}" in action.gray_reasons, line
    assert not _rule_allows(_allow(program, [sub]), line)


def test_an_unknown_option_before_a_double_dash_is_gray_too() -> None:
    assert any(r.startswith(f"{UNKNOWN}:") for r in _gray("podman --runroot -- ps"))
    assert any(r.startswith(f"{UNKNOWN}:") for r in _gray("dnf --nosuch -- list"))


def test_a_double_dash_after_the_subcommand_changes_nothing() -> None:
    assert _gray("npm view lodash -- name") == ()
    assert _gray("npm ls -- x") == ()


# ------------------------------------------------- R49-4: the words as written


@pytest.mark.parametrize(
    ("line", "option"),
    [
        ("pip list --isolated --index-url=http://h.example/simple", "--index-url"),
        ("pip list --isolated --proxy=http://h.example:3128", "--proxy"),
        ("pip list -o --isolated --extra-index-url http://h.example/s", "--extra-index-url"),
        ("npm view lodash name --tag --registry=http://h.example/", "--registry"),
        ("npm view lodash name --scope --registry=http://h.example/", "--registry"),
        ("npm ls --tag --userconfig=./rc", "--userconfig"),
        ("npm view lodash name -registry=http://h.example/", "--registry"),
        ("npm view lodash name -registry http://h.example/", "--registry"),
        ("npm view lodash name -reg=http://h.example/", "--reg"),
        ("npm ls -userconfig=./rc", "--userconfig"),
        ("npm ls -C ./web", "-C"),
        ("npm view lodash name -C ./web", "-C"),
        ("pnpm ls --dir ../other", "--dir"),
        ("yarn list --cwd ../other", "--cwd"),
        ("npm view @x/y version --@x:registry=http://h.example/", "--@x:registry"),
        ("npm view @x/y version --@X:Registry=http://h.example/", "--@X:Registry"),
    ],
)
def test_the_list_is_compared_with_the_words_as_written(line: str, option: str) -> None:
    gray = _gray(line)
    assert f"{REDIRECT}:{option}" in gray, (line, gray)
    program, sub = line.split()[0], line.split()[1]
    assert not _rule_allows(_allow(program, [sub]), line)


@pytest.mark.parametrize(
    ("line", "option"),
    [
        # ``-e`` is ``--editable`` (a flag) in ``pip list``; the table reads it as taking a value
        # and swallowed ``-i`` (measured: real pip asked the index)
        ("pip list -e -i http://h.example/simple -o", "-i"),
        ("pip list -ihttp://h.example/simple", "-i"),
        ("apt list -oDir::Bin::dpkg=./x.sh", "-o"),
    ],
)
def test_short_options_are_compared_as_written(line: str, option: str) -> None:
    assert f"{REDIRECT}:{option}" in _gray(line), (line, _gray(line))


def test_short_options_off_the_list_stay_plain() -> None:
    for line in ("cargo tree -i serde", "npm ls -p", "pip list -v", "gem list -r", "apt list -a"):
        assert not any(r.startswith(REDIRECT) for r in _gray(line)), line


def test_pip_isolated_is_a_flag() -> None:
    # measured: ``pip --isolated list`` runs ``list``; as a value-taking option the table read
    # ``install`` as its value and lost the network and write tags
    action = _one("pip --isolated install somepkg")
    assert action.subcommand == "install"
    assert {"network_egress", "file_write"} <= set(action.risk_tags)
    assert _one("pip --isolated list").subcommand == "list"


def test_words_after_the_end_of_options_are_operands() -> None:
    assert not any(r.startswith(REDIRECT) for r in _gray("npm search -- --registry"))
    assert not any(r.startswith(REDIRECT) for r in _gray("npm view x -- --registry=http://h/"))


def test_single_dash_long_options_are_npm_only() -> None:
    # optparse reads ``-index-url`` as ``-i ndex-url``: pip's table sees ``-i``
    assert f"{REDIRECT}:-i" in _gray("pip list -index-url")
    # not npm: a single-dash word is no long option
    assert not any(r.startswith(REDIRECT) for r in _gray("cargo tree -registry"))


# ------------------------------------------------- R49-5: python -m pip


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("python -m pip list -o --index-url=http://h.example/s", f"{REDIRECT}:--index-url"),
        ("python -m pip --index-url=http://h.example/s list -o", f"{VALUED}:--index-url"),
        ("py -m pip list --proxy=http://h.example:3128", f"{REDIRECT}:--proxy"),
        ("python3 -m pip --python ./evil list", f"{VALUED}:--python"),
        ("python -X dev -m pip list --index-url http://h/s", f"{REDIRECT}:--index-url"),
        ("python -Bm pip list --index-url http://h/s", f"{REDIRECT}:--index-url"),
        ("python -mpip list --index-url http://h/s", f"{REDIRECT}:--index-url"),
    ],
)
def test_python_m_pip_gets_pips_judgements(line: str, reason: str) -> None:
    action = _actions(line)[0]
    assert reason in action.gray_reasons, (line, action.gray_reasons)
    assert action.subcommand == "list", line


def test_python_m_pip_plain_is_unchanged() -> None:
    assert _one("python -m pip list").subcommand == "list"
    assert _gray("python -m pip list") == ()
    assert "network_egress" in _one("python -m pip install requests").risk_tags


def test_after_inline_code_there_is_no_module() -> None:
    # ``python -c CODE -m pip ...``: everything after CODE is the code's sys.argv; the line is
    # gray for the inline code, and pip's options are not read as pip's
    line = "python -c 'print(1)' -m pip list --index-url=http://h/s"
    gray = _of(line, "python").gray_reasons
    assert "inline-code:-c" in gray, gray
    assert not any(r.startswith(REDIRECT) for r in gray), gray
    # the code may start with "-": it is still the code, not an option before ``-m`` (a mutant
    # that read on past ``-c`` survived the first round)
    gray = _of("python -c -x -m pip list --index-url=http://h/s", "python").gray_reasons
    assert not any(r.startswith(REDIRECT) for r in gray), gray


# ------------------------------------------------- R49-6: environment variables


@pytest.mark.parametrize(
    "name", ["USERPROFILE", "userprofile", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA"]
)
def test_windows_home_variables_are_gray_like_home(name: str) -> None:
    # measured: ``USERPROFILE=<dir> docker images`` read <dir>\.docker\config.json
    line = f"{name}=/c/t docker images"
    assert "home-reassigned" in _gray(line), line
    assert not _rule_allows(_allow("docker", ["images"]), line)


@pytest.mark.parametrize("name", ["RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTDOC"])
def test_cargo_compiler_variables_are_code(name: str) -> None:
    # measured: ``RUSTC=./m.cmd cargo tree`` ran m.cmd
    line = f"{name}=./m cargo tree"
    action = _of(line, "cargo")
    assert "exec" in action.risk_tags
    assert f"env-code-injection:{name}" in action.gray_reasons
    assert not _rule_allows(_allow("cargo", ["tree"]), line)


# ------------------------------------------------- R49-7: prefixes and exact names


@pytest.mark.parametrize(
    "line",
    [
        "uv sync --extra dev",
        "uv export --extra docs",
        "uv tree --extra dev",
        "uv python install --default",
        "cargo tree --reg x",
        "npm ls --global",
        "npm root --global",
        "dnf list --repo fedora",
        "dnf list --repoid=fedora",
        "conda list -c",
        "podman images --ur=ssh://h.example/x",
    ],
)
def test_no_prefix_where_the_program_takes_none_and_no_exact_option(line: str) -> None:
    assert not any(r.startswith(REDIRECT) for r in _gray(line)), (line, _gray(line))


@pytest.mark.parametrize(
    ("line", "option"),
    [
        ("npm view x --reg=http://h/", "--reg"),
        ("pip list --ind=http://h/s", "--ind"),
        ("dnf list --setop=pluginpath=./p", "--setop"),
        ("conda search numpy --chan http://h/", "--chan"),
        ("conda search numpy -c http://h/", "-c"),
        ("uv sync --extra-index-url http://h/s", "--extra-index-url"),
        ("cargo tree --registry x", "--registry"),
        ("podman images --url=ssh://h.example/x", "--url"),
    ],
)
def test_prefixes_and_full_names_still_count(line: str, option: str) -> None:
    assert f"{REDIRECT}:{option}" in _gray(line), (line, _gray(line))


# ------------------------------------------------- R49-1: --config-env


@pytest.mark.parametrize("name", ["off", "false", "NO", "no"])
def test_config_env_for_a_pager_is_gray_whatever_the_variable_is_called(name: str) -> None:
    line = f"{name}='sh ./x.sh' git --config-env=pager.log={name} log"
    action = _one(line)
    assert "git-config-exec:pager.log" in action.gray_reasons, line
    assert not _rule_allows(_allow("git", ["log"]), line)
    assert "git-config-exec:pager.log" in _gray(f"git --config-env pager.log={name} log")


def test_a_false_pager_given_with_c_is_still_plain() -> None:
    assert _gray("git -c pager.log=off log") == ()


# ------------------------------------------------- R49-12: the second reading


@pytest.mark.parametrize(
    "line",
    [
        "npm --before install view left-pad",  # measured: npm ran ``view``
        "yarn --cache-folder install info x",
        "npm --foo install info x",
        "pip -x install index versions",
    ],
)
def test_the_second_reading_counts_when_the_first_moves_code(line: str) -> None:
    assert sources.network_source(_actions(line)) is not None, line


def test_a_versioned_name_is_asked_by_its_family() -> None:
    # ``pip3.12`` is not in the package tables; its family is (a mutant that skipped the family
    # survived the first round)
    assert sources.network_source(_actions("pip3.12 -x install index versions")) is not None


def test_both_readings_moving_code_is_no_source() -> None:
    assert sources.network_source(_actions("npm -x install ci")) is None
    assert sources.network_source(_actions("npm install view")) is None  # no unknown option


# ------------------------------------------------- R49-11: check 7


def test_an_rsync_rule_with_a_subcommand_needs_domain_in() -> None:
    for sub in (["--archive"], ["-a"], ["x"]):
        assert "allow-network" in _syntax(_allow("rsync", sub)), sub


@pytest.mark.parametrize("sub", ["request-pull", "maintenance"])
def test_git_request_pull_and_maintenance_reach_the_network(sub: str) -> None:
    assert "allow-network" in _syntax(_allow("git", [sub]))
    line = {
        "request-pull": "git request-pull v1.0 https://h.example/r.git main",
        "maintenance": "git maintenance run --task=prefetch",
    }[sub]
    assert "network_egress" in _one(line).risk_tags


def test_every_listed_subcommand_is_asked_of_the_parser() -> None:
    # (a mutant the review found alive asked only the first) ``gh copilot`` reaches the network
    # by the parser, not by the table
    assert "allow-network" not in _syntax(_allow("gh", ["config"]))
    assert "allow-network" in _syntax(_allow("gh", ["config", "copilot"]))


# ------------------------------------------------- R49-8, R49-14: tests-fail and shadowed


def _rule(rid: str, action: str, platform: str | None, **match: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"id": rid, "tool": ["Bash"], "match": dict(match), "action": action}
    out["reason"] = "r"
    if platform:
        out["platform"] = [platform]
    return out


def test_a_failing_test_names_each_machines_rule() -> None:
    rules = [
        _rule("ask-qq-w", "ask", "windows", program="qq"),
        _rule("ask-qq-p", "ask", "posix", program="qq"),
    ]
    tests = [bash("qq one", "allow"), bash("qq two", "allow"), bash("git status", "allow")]
    said = [f.message for f in shared_run(rules, tests).findings if f.code == "tests-fail"]
    for n in (1, 2):
        mine = [m for m in said if m.startswith(f"proposed test #{n} ")]
        assert len(mine) == 2, said
        assert any(" on windows " in m and "ask-qq-w" in m for m in mine), mine
        assert any(" on posix " in m and "ask-qq-p" in m for m in mine), mine


def test_the_same_rule_on_both_machines_is_still_one_line() -> None:
    rules = [_rule("ask-qq", "ask", None, program="qq")]
    tests = [bash("qq one", "allow"), bash("git status", "allow")]
    said = [f.message for f in shared_run(rules, tests).findings if f.code == "tests-fail"]
    mine = [m for m in said if m.startswith("proposed test #1 ")]
    assert len(mine) == 1, said
    assert " on " not in mine[0].split("(")[0], said


def _policy_with_tests(lines: list[str]) -> str:
    extra = "".join(
        f'  - {{ tool: Bash, input: {{ command: "{c}" }}, expect: gray }}\n' for c in lines
    )
    return MINI + extra


def test_an_existing_test_made_stricter_differently_shows_both_machines() -> None:
    policy = _policy_with_tests(["zz 0"])
    rules = [
        _rule("ask-zz-w", "ask", "windows", program="zz"),
        _rule("deny-zz-p", "deny", "posix", program="zz"),
    ]
    report = shared_run(
        rules,
        [bash("zz 1", "ask", platform=["windows"]), bash("git status", "allow")],
        policy=policy,
    )
    said = [f.message for f in report.findings if f.code == "tests-fail"]
    existing = [m for m in said if m.startswith("existing test #5")]
    assert any(" on windows " in m and "ask-zz-w" in m for m in existing), said
    assert any(" on posix " in m and "deny-zz-p" in m for m in existing), said


def test_six_existing_tests_with_two_lines_each_show_five_tests() -> None:
    # (a mutant the review found alive cut the existing tests by LINES at the call site)
    policy = _policy_with_tests([f"zz {i}" for i in range(6)])
    rules = [
        _rule("ask-zz-w", "ask", "windows", program="zz"),
        _rule("deny-zz-p", "deny", "posix", program="zz"),
    ]
    report = shared_run(rules, [bash("git status", "allow")], policy=policy)
    said = [f.message for f in report.findings if f.code == "tests-fail"]
    shown = [m for m in said if m.startswith("existing test #")]
    assert len(shown) == 10, said
    assert len({m.split(" ")[2] for m in shown}) == 5
    assert "and 1 more existing tests fail" in said


def test_an_allow_overruled_by_no_rule_is_not_said_to_be_shadowed_by_one() -> None:
    allow = {
        "id": "allow-head",
        "tool": ["Bash"],
        "match": {"program": "head", "path_inside_project": True},
        "action": "allow",
    }
    tests = [
        bash("head -n 3 a.txt; zork", "gray"),
        bash("head b.txt && zork", "gray"),
        bash("head c.txt | zork", "gray"),
        bash("tail a.txt", "gray"),
        bash("git status", "allow"),
        bash("wc a.txt", "gray"),
    ]
    said = [f.message for f in shared_run([allow], tests).findings if f.code == "shadowed"]
    assert len(said) == 1, said
    assert "another command of the same line" in said[0]
    assert "overruled" not in said[0]
    assert "edit the policy file" not in said[0]


# ------------------------------------------------- R49-9: doctor asks in two places


def _git(
    version: tuple[int, str] | None, home: tuple[int, str] | None, outside: tuple[int, str] | None
) -> Any:
    def ask(args: list[str], where: str) -> tuple[int, str] | None:
        if args == ["--version"]:
            return version
        assert args == ["config", "--show-scope", "--get-all", "-z", "safe.bareRepository"]
        return {"home": home, "outside": outside}[where]

    return ask


V = (0, "git version 2.48.1.windows.1\n")
EXPLICIT = (0, "global\0explicit\0")


@pytest.mark.parametrize(
    ("home", "outside", "status"),
    [
        (EXPLICIT, EXPLICIT, doctor.OK),
        # a home that is a repository turning it on through includeIf (measured: git ran the
        # program elsewhere while revision 49 said ok)
        (EXPLICIT, (1, ""), doctor.WARN),
        ((0, "global\0explicit\0global\0all\0"), EXPLICIT, doctor.WARN),
        # the environment's command scope (measured: GIT_CONFIG_PARAMETERS overrode it)
        (
            (0, "global\0explicit\0command\0all\0"),
            (0, "global\0explicit\0command\0all\0"),
            doctor.WARN,
        ),
        # a value with a line break is one value (measured: revision 49 split it into a fake scope)
        ((0, "local\0z\nsystem\texplicit\0"), (1, ""), doctor.WARN),
        # read by lines, this value would end in a fake ``global`` = ``explicit`` (a mutant that
        # split at line breaks survived the first round)
        ((0, "local\0a\nglobal\nexplicit\0"), (0, "local\0a\nglobal\nexplicit\0"), doctor.WARN),
        ((0, "global\0Explicit\0"), (0, "global\0Explicit\0"), doctor.WARN),
        ((0, "command\0explicit\0"), (0, "command\0explicit\0"), doctor.OK),
        (EXPLICIT, None, doctor.INFO),
        (EXPLICIT, (128, ""), doctor.INFO),
    ],
)
def test_doctor_needs_explicit_in_both_places(
    home: tuple[int, str] | None, outside: tuple[int, str] | None, status: str
) -> None:
    (check,) = doctor.check_git_bare_repository(_git(V, home, outside))
    assert check.status == status, check.detail


def test_doctor_says_where_the_two_places_differ() -> None:
    (check,) = doctor.check_git_bare_repository(_git(V, EXPLICIT, (1, "")))
    assert "'explicit' in your home directory and not set outside any repository" in check.detail
    (check,) = doctor.check_git_bare_repository(
        _git(V, (0, "global\0Explicit\0"), (0, "global\0Explicit\0"))
    )
    assert "compares the value as written" in check.detail


def test_doctor_ok_text_names_the_dot_git_exception() -> None:
    (check,) = doctor.check_git_bare_repository(_git(V, EXPLICIT, EXPLICIT))
    assert "not named .git" in check.detail


def test_a_version_answer_with_an_error_code_is_not_read() -> None:
    (check,) = doctor.check_git_bare_repository(
        _git((128, "git version 2.48.1\n"), EXPLICIT, EXPLICIT)
    )
    assert check.status == doctor.INFO


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_ask_git_runs_in_the_home_directory_and_outside_any_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    subprocess.run(["git", "init", "-q", str(home)], check=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    # the temporary directory inside that repository too: only GIT_CEILING_DIRECTORIES keeps git
    # from finding it from "outside"
    import tempfile

    (home / "tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(home / "tmp"))
    inside = doctor._ask_git(["rev-parse", "--git-dir"], "home")
    assert inside is not None
    assert inside[0] == 0, inside
    outside = doctor._ask_git(["rev-parse", "--git-dir"], "outside")
    assert outside is not None
    assert outside[0] != 0, outside


def test_doctor_guards_the_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> list[doctor.Check]:
        raise RuntimeError("boom")

    monkeypatch.setattr(doctor, "check_git_bare_repository", broken)
    monkeypatch.setattr(doctor, "check_claude_code", lambda: [])
    found = doctor.run_checks(str(tmp_path / "proj"), home=str(tmp_path / "home"))
    mine = [c for c in found if c.name == "git-bare-repository"]
    assert mine
    assert mine[0].status == doctor.FAIL


# ------------------------------------------------- R49-10: not the current directory

VARIABLE = "NoDefaultCurrentDirectoryInExePath"  # (Windows reads it as written)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows searches the current directory")
def test_doctor_does_not_find_programs_in_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "zzbkprobe.exe").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(VARIABLE, raising=False)
    assert shutil.which("zzbkprobe") is not None  # what Python itself does
    assert doctor._on_path("zzbkprobe") is None
    assert VARIABLE not in os.environ  # restored


def test_doctor_looks_for_claude_the_same_way(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def on_path(name: str) -> None:
        asked.append(name)

    monkeypatch.setattr(doctor, "_on_path", on_path)
    monkeypatch.setattr(doctor.glob, "glob", lambda pattern: [])
    doctor.check_claude_code()
    assert asked == ["claude"]


def test_doctor_restores_the_variable_it_sets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(VARIABLE, "keep")
    doctor._on_path("git")
    assert os.environ.get(VARIABLE) == "keep"


# ------------------------------------------------- unchanged neighbours


@pytest.mark.parametrize(
    "line",
    [
        "git status",
        "git -c color.ui=never log",
        "docker images",
        "docker ps --format json",
        "npm ls --depth=0",
        "npm view lodash version",
        "pip list --format=json",
        "pip list --outdated",
        "uv sync --frozen",
        "cargo tree",
        "dnf list installed",
        "conda list",
    ],
)
def test_everyday_lines_stay_plain(line: str) -> None:
    assert _gray(line) == (), (line, _gray(line))


def test_the_review_lines_are_no_longer_allowed_by_a_named_subcommand_rule() -> None:
    cases = [
        ("npm", ["view"], "npm -C web -- view lodash name"),
        ("npm", ["view"], "npm view lodash name --tag --registry=http://127.0.0.1:9/"),
        ("npm", ["view"], "npm view lodash name -registry=http://127.0.0.1:9/"),
        ("npm", ["view"], "npm view @x/y version --@x:registry=http://127.0.0.1:9/"),
        ("pip", ["list"], "pip list -o --isolated --index-url=http://127.0.0.1:9/s"),
        ("docker", ["images"], "USERPROFILE=./x docker images"),
        ("cargo", ["tree"], "RUSTC=./m.cmd cargo tree"),
        ("git", ["log"], "off='sh ./x.sh' git --config-env=pager.log=off log"),
        ("git", ["status"], "GIT_TEST_FSMONITOR='sh x.sh' git status"),
        ("git", ["show"], "GIT_REDIRECT_STDOUT=out.txt git show :a"),
    ]
    for program, sub, line in cases:
        for machine in MACHINES:
            assert not _rule_allows(_allow(program, sub), line, machine), (line, machine)
