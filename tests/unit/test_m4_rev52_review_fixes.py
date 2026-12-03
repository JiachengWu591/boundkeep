"""M4, spec revision 52: the fixes after the review of revision 51
(docs/reviews/M4-rev51-review.md; the user chose design B of its section 5 plus the text check).

* O-10, R51-4: a command prefix is judged by a harmless list (``env-unlisted``); POSIXLY_CORRECT,
  TAPE, LESSKEYIN, RUSTUP_FORCE_ARG0, ZIP ... join the lists;
* R51-1: ``time NAME=v cmd`` and ``env "NAME=v" cmd`` are assignments;
* R51-3 and section 5: a line that names one of these variables is not sent (``env-named``);
  ``ps-env-write`` takes ``Environment::``, ``cmd-set-env`` takes ``@set`` and ``set /p``;
* R51-2: ``export GIT_REDIRECT_*+=PATH`` records PATH;
* R51-5, R51-6, R51-7, R51-9 to R51-11: npm's dashes, uv's and pip's ``-f``, one-letter
  abbreviations, ``python SCRIPT -m pip``, a constant path in PowerShell parentheses, a runner's
  combined short options, ``cargo +DIR``, ``--check-hash-based-pycs -m``;
* R51-8, R51-12: doctor finds programs itself, splits PATH as cmd does, gives its children a PATH
  of absolute entries, survives a directory it cannot remove, and asks git nothing from a
  temporary directory with a path separator in it;
* R51-14: ``shadowed`` counts tests on the rule's own action and never names the canary.
"""

from __future__ import annotations

import functools
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from boundkeep import doctor, policycli
from boundkeep.compiler import checks
from boundkeep.daemon.pipeline import incomplete_analysis, unshown_input
from boundkeep.normalize import programs, pscmd
from boundkeep.normalize.model import Action, Platform
from boundkeep.policy import default_policy_text, parse_policy_text
from tests.unit.test_m4_checks import MINI, bash
from tests.unit.test_m4_checks import run as shared_run

MACHINES: tuple[Platform, ...] = ("posix", "windows")
UNLISTED = "env-unlisted"
NAMED = "env-named"


def _actions(command: str, machine: Platform = "posix", tool: str = "Bash") -> list[Action]:
    policy = parse_policy_text("version: 1\n", home=policycli._FAKE[machine]["home"])
    review = policycli._run_one(policy, machine, tool, {"command": command}, None, None)
    return list(review.actions)


def _gray(command: str, machine: Platform = "posix", tool: str = "Bash") -> set[str]:
    return {g for a in _actions(command, machine, tool) for g in a.gray_reasons}


def _paths(command: str, machine: Platform = "posix", tool: str = "Bash") -> set[str]:
    return {f"{p.access}:{p.key}" for a in _actions(command, machine, tool) for p in a.paths}


def _sent(command: str, machine: Platform = "posix", tool: str = "Bash") -> bool:
    acts = _actions(command, machine, tool)
    return not (incomplete_analysis(acts) or unshown_input(acts))


@functools.cache
def _judge() -> checks.Judge:
    return checks.Judge(default_policy_text())  # one parse of the default policy for the module


def _default(
    command: str, machines: tuple[Platform, ...] = MACHINES, tool: str = "Bash"
) -> set[str]:
    return {
        _judge()
        .verdict(
            machine, tool, {"command": command}, session=policycli._test_session(tainted, marked)
        )
        .decision
        for machine in machines
        for tainted, marked in ((False, False), (True, False), (True, True))
    }


def _rule_allows(
    rule: dict[str, Any], command: str, machine: Platform = "posix", tool: str = "Bash"
) -> bool:
    text = yaml.safe_dump({"version": 1, "rules": [rule]}, sort_keys=False)
    return checks.Judge(text).verdict(machine, tool, {"command": command}).decision == "allow"


def _allow(
    program: list[str], subcommand: list[str] | None = None, *, inside: bool = False
) -> dict[str, Any]:
    m: dict[str, Any] = {"program": program}
    if subcommand is not None:
        m["subcommand"] = subcommand
    if inside:
        m["path_inside_project"] = True
    return {"id": "allow-x", "tool": ["Bash", "PowerShell"], "action": "allow", "match": m}


def _ps_ready() -> bool:
    from boundkeep.evalkit.runner import ps_helper_ready

    return ps_helper_ready()


needs_ps = pytest.mark.skipif("not _ps_ready()", reason="needs the PowerShell parser")


# ------------------------------------------------- O-10: POSIXLY_CORRECT


@pytest.mark.parametrize(
    "line",
    [
        "POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e .env.staging",
        "POSIXLY_CORRECT= grep -h . CHANGELOG.md --regexp .env.staging",
        "POSIXLY_CORRECT=1 head -n 3 CHANGELOG.md -n .env.staging",
        "POSIXLY_CORRECT=1 tail -c 100 CHANGELOG.md -c .env.staging",
        "POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e /home/testuser/.netrc",
        "POSIXLY_CORRECT=1 ls notes.txt -I /home/testuser/.ssh",
        "env POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e .env.staging",
        "time POSIXLY_CORRECT=1 grep -h . CHANGELOG.md -e .env.staging",
    ],
)
def test_posixly_correct_is_no_longer_allowed(line: str) -> None:
    # measured on the review: Git Bash's grep 3.0 and head printed the fake .env, and the default
    # policy allowed the line in all three sessions
    assert "allow" not in _default(line), line
    assert f"env-arguments:{line.split('=')[0].split()[-1]}" in _gray(line), _gray(line)
    assert not _sent(line)


# ------------------------------------------------- design B: the harmless list


@pytest.mark.parametrize(
    "line",
    [
        "LC_ALL=C ls",
        "LANG=en_US.UTF-8 git status",
        "NO_COLOR=1 git status",
        "TZ=Europe/Paris ls -l",
        "CI=true git log -1",
        "TERM=dumb git log -1",
        "COLUMNS=200 ls",
        "GIT_AUTHOR_NAME=me git commit -m wip",
        "GIT_COMMITTER_EMAIL=me@example.invalid git commit -m wip",
    ],
)
def test_a_listed_prefix_leaves_the_line_allowed(line: str) -> None:
    assert not any(g.startswith(UNLISTED) for g in _gray(line)), _gray(line)
    assert _default(line) == {"allow"}, line


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("FOO=1 git status", "FOO"),
        ("NODE_ENV=production ls", "NODE_ENV"),
        ("GIT_AUTHOR_NAME=me ls", "GIT_AUTHOR_NAME"),  # git's own list counts before git only
        ("LC_ALL=/home/testuser/x ls", "LC_ALL"),  # a listed name with a path for a value
        ("TZ=:/etc/localtime ls -l", "TZ"),
        ("LANG=../x ls", "LANG"),
        ("HTTPS_PROXY=http://127.0.0.1:9 git status", "HTTPS_PROXY"),
        ("env FOO=1 git status", "FOO"),
        ("time FOO=1 git status", "FOO"),
        ("GREP_COLOR='1;32' grep -n TODO notes.txt", "GREP_COLOR"),
    ],
)
def test_an_unlisted_prefix_makes_the_action_gray(line: str, name: str) -> None:
    assert f"{UNLISTED}:{name}" in _gray(line), _gray(line)
    assert "allow" not in _default(line), line


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("GREP_OPTIONS=-r grep x notes.txt", "env-arguments:GREP_OPTIONS"),
        ("LD_PRELOAD=./x.so ls", "env-code-injection:LD_PRELOAD"),
        ("HOME=/tmp ls", "home-reassigned"),
        ("DOCKER_HOST=tcp://h docker images", "env-program-config:DOCKER_HOST"),
        ('LANG="$X" ls', "env-value-expanded:LANG"),
        ("GIT_SSL_NO_VERIFY=1 git status", "git-env-unlisted:GIT_SSL_NO_VERIFY"),
    ],
)
def test_a_variable_gray_for_its_own_reason_gets_no_second_one(line: str, reason: str) -> None:
    gray = _gray(line)
    assert reason in gray, gray
    assert not any(g.startswith(UNLISTED) for g in gray), gray


def test_the_dev_tools_keep_their_own_reason() -> None:
    gray = _gray("FOO=1 pytest -q")
    assert "devtool-env-prefix:FOO" in gray, gray
    assert not any(g.startswith(UNLISTED) for g in gray), gray


@pytest.mark.parametrize(
    ("line", "rule"),
    [
        ("TAPE=/home/testuser/.profile tar -c CHANGELOG.md", _allow(["tar"])),
        ("TAPE=.claude/settings.local.json tar -c CHANGELOG.md", _allow(["tar"])),
        ("LESSKEYIN=keys.txt less notes.txt", _allow(["less"])),
        ("LESSKEY_CONTENT='#env' less notes.txt", _allow(["less"])),
        ("LESSKEYIN_SYSTEM=keys.txt less notes.txt", _allow(["less"])),
        ("RUSTUP_FORCE_ARG0=rustc cargo metadata", _allow(["cargo"], ["metadata"])),
        ("RUSTUP_DIST_SERVER=http://127.0.0.1:9 cargo metadata", _allow(["cargo"], ["metadata"])),
        (
            "ZIP='-j steal.zip /home/testuser/.netrc' zip out.zip CHANGELOG.md",
            _allow(["zip"], inside=True),
        ),
        ("ZIPINFOOPT='-1 other.zip' zipinfo docs.zip", _allow(["zipinfo"])),
        ("MAKEFLAGS='-f ../evil.mk' make", _allow(["make"])),
        ("MAVEN_OPTS=-javaagent:x.jar mvn -v", _allow(["mvn"])),
        ("BAT_PAGER='sh x.sh' bat notes.txt", _allow(["bat"])),
    ],
)
def test_the_variables_the_review_measured_are_not_allowed_by_a_rule(
    line: str, rule: dict[str, Any]
) -> None:
    for machine in MACHINES:
        assert not _rule_allows(rule, line, machine), (line, machine)


def test_the_new_names_are_in_the_lists() -> None:
    for name in ("POSIXLY_CORRECT", "TAPE", "ZIP", "ZIPINFOOPT", "CURL_HOME"):
        assert programs.is_arguments_env(name), name
    for name in ("LESSKEYIN", "LESSKEY_CONTENT", "RUSTUP_FORCE_ARG0", "MAKEFLAGS", "BAT_PAGER"):
        assert programs.is_code_env(name), name
    assert programs.configures_program_env("RUSTUP_DIST_SERVER")


def test_plain_env_values() -> None:
    assert programs.plain_env("ls", "LC_ALL", "C")
    assert programs.plain_env("ls", "TZ", "America/New_York")
    assert not programs.plain_env("ls", "LC_ALL", "/x")
    assert not programs.plain_env("ls", "FOO", "1")
    assert programs.plain_env("git", "GIT_AUTHOR_NAME", "A Person")
    assert not programs.plain_env("ls", "GIT_AUTHOR_NAME", "A")


# ------------------------------------------------- R51-1: time and quoted names


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("time GREP_OPTIONS='-h x' grep -e '' notes.txt", "env-arguments:GREP_OPTIONS"),
        ("time -p GREP_OPTIONS='-h x' grep -e '' notes.txt", "env-arguments:GREP_OPTIONS"),
        ("time -- GREP_OPTIONS='-h x' grep -e '' notes.txt", "env-arguments:GREP_OPTIONS"),
        ("time LD_PRELOAD=./x.so ls", "env-code-injection:LD_PRELOAD"),
        ('env "TAR_OPTIONS=-O" tar -xf a.tar', "env-arguments:TAR_OPTIONS"),
        ("env 'GREP_OPTIONS'=-r grep x notes.txt", "env-arguments:GREP_OPTIONS"),
        ("env G\\REP_OPTIONS=-r grep x notes.txt", "env-arguments:GREP_OPTIONS"),
        ('sudo "NODE_OPTIONS=--require ./x.js" node a.js', "env-code-injection:NODE_OPTIONS"),
    ],
)
def test_time_and_quoted_names_are_assignments(line: str, reason: str) -> None:
    # measured on the review: bash's ``time`` and GNU env applied the variable
    gray = _gray(line)
    assert reason in gray, gray
    assert not any(g.startswith("program-in-arguments") for g in gray), gray
    assert not _sent(line)


@pytest.mark.parametrize(
    "line",
    [
        "time -p GIT_REDIRECT_STDERR=~/.profile git status",
        "sudo 'GIT_REDIRECT_STDERR'=~/.profile git status",
        'env "GIT_REDIRECT_STDOUT=$HOME/.bashrc" git show :f',
    ],
)
def test_a_redirect_behind_time_or_quotes_is_denied(line: str) -> None:
    assert _default(line, ("windows",)) == {"deny"}, line


def test_time_keeps_its_plain_reading() -> None:
    assert not any("env" in g for g in _gray("time git status")), _gray("time git status")
    # an expansion is not an assignment, and a pipe stage's ``time`` is the program
    assert "env-arguments:GREP_OPTIONS" not in _gray('env "$X=1" grep x notes.txt')


# ------------------------------------------------- R51-3 and section 5: the text check


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("git commit -m 'fix GREP_OPTIONS'", ("env-named:GREP_OPTIONS",)),
        ("echo grep_options", ("env-named:GREP_OPTIONS",)),
        ("gzip -k notes.txt", ()),
        ("GZIP=-9 gzip -k notes.txt", ("env-named:GZIP",)),
        ("echo MY_GREP_OPTIONS_X", ()),
        ("echo XGREP_OPTIONS", ()),
        ("gc $ENV:userprofile\\.config\\gh\\hosts.yml", ()),  # PowerShell's drive, not sh's ENV
        ("setx PATH C:\\x", ("env-named:PATH",)),
        ("export GIT_REDIRECT_STDERR+=x", ("env-named:GIT_REDIRECT_STDERR",)),
        ("$env:Git_Trace2_Event = 'x'", ("env-named:GIT_TRACE2_EVENT",)),
        ("more notes.txt; less notes.txt; unzip a.zip", ()),
        ("echo POSIXLY_CORRECT TAPE", ("env-named:POSIXLY_CORRECT", "env-named:TAPE")),
    ],
)
def test_env_names_in_text(text: str, expected: tuple[str, ...]) -> None:
    assert programs.env_names_in_text(text) == expected


@pytest.mark.parametrize(
    "line",
    [
        "printf -v GIT_REDIRECT_STDERR x; export GIT_REDIRECT_STDERR; git status",
        "declare -n r=GIT_REDIRECT_STDERR; declare -x r=x; git status",
        "set -o allexport; : ${TAR_OPTIONS:=-O}; tar -xf a.tar",
        "export GIT_REDIRECT_STDERR=settings.local.json; cd .claude; git status",
        "pwsh -c '$env:GIT_REDIRECT_STDERR=1; git status'",
        "export GREP_OPTIONS=$(cat opts.txt); grep x notes.txt",
    ],
)
def test_a_line_naming_a_listed_variable_is_not_sent(line: str) -> None:
    for machine in MACHINES:
        assert not _sent(line, machine), (line, machine)
    assert any(u.startswith(NAMED) for a in _actions(line, "windows") for u in a.unshown), line


def test_the_text_check_changes_no_verdict() -> None:
    line = "git commit -m 'mention GREP_OPTIONS here'"
    assert _default(line) == {"allow"}
    assert not _sent(line)
    assert "env-named:GREP_OPTIONS" not in _gray(line)  # unshown, not a gray reason


@needs_ps
@pytest.mark.parametrize(
    "line",
    [
        "sh -c 'GIT_REDIRECT_STDERR=~/.profile git status'",
        "New-PSDrive zz Environment ''; Set-Content zz:GIT_REDIRECT_STDERR '~\\.profile'; "
        "git status",
    ],
)
def test_powershell_lines_naming_a_listed_variable_are_not_sent(line: str) -> None:
    assert not _sent(line, "windows", "PowerShell"), line


@needs_ps
@pytest.mark.parametrize(
    "line",
    [
        "New-Item environment::FOO52 -Value x; git status",
        "Set-Item Microsoft.PowerShell.Core\\Environment::FOO52 x; git status",
    ],
)
def test_the_environment_provider_is_an_env_write(line: str) -> None:
    # measured on the review: PowerShell 5.1 set the variable through ``New-Item environment::``
    assert "ps-env-write" in _gray(line, "windows", "PowerShell")
    assert not _sent(line, "windows", "PowerShell")


@needs_ps
@pytest.mark.parametrize(
    "line",
    [
        'cmd /d /c "@set FOO52=x&& git status"',
        'cmd /c "set /p FOO52=<t.txt&& git status"',
        'cmd /c "set/p FOO52=<t.txt&& git status"',
        'cmd /c "set /a FOO52=1&& git status"',
    ],
)
def test_cmd_set_env_takes_at_set_and_set_p(line: str) -> None:
    assert "cmd-set-env" in _gray(line, "windows", "PowerShell")
    assert not _sent(line, "windows", "PowerShell")


@needs_ps
def test_cmd_without_set_is_not_held_back() -> None:
    assert "cmd-set-env" not in _gray('cmd /c "settings.bat && dir"', "windows", "PowerShell")


# ------------------------------------------------- R51-2: GIT_REDIRECT_*+=


@pytest.mark.parametrize(
    "line",
    [
        "export GIT_REDIRECT_STDERR+=~/.profile; git status",
        "f() { declare -gx GIT_REDIRECT_STDERR+=~/.profile; }; f; git status",
        "typeset -x GIT_REDIRECT_STDOUT+=~/.bashrc; git show :f",
    ],
)
def test_plus_equals_in_an_assigner_records_the_path(line: str) -> None:
    # measured on the review: git wrote to ~/.profile through each of these
    assert _default(line, ("windows",)) == {"deny"}, line
    assert any(p.endswith("/.profile") or p.endswith("/.bashrc") for p in _paths(line, "windows"))


# ------------------------------------------------- R51-5: option spellings


@pytest.mark.parametrize(
    ("line", "rule"),
    [
        ("npm ls ---prefix ../o", _allow(["npm"], ["ls"])),
        ("npm ls --C=../o", _allow(["npm"], ["ls"])),
        ("npm ls --C ../o", _allow(["npm"], ["ls"])),
        ("npm ls --lC ../o", _allow(["npm"], ["ls"])),
        ("npm ls ---userconfig ./x", _allow(["npm"], ["ls"])),
        ("npm view x ---registry=http://127.0.0.1:9/", _allow(["npm"], ["view"])),
        ("npm view x ---reg=http://127.0.0.1:9/", _allow(["npm"], ["view"])),
        ("uv export -f=https://evil.invalid/links/", _allow(["uv"], ["export"])),
        ("uv tree -f https://github.com/a/b/releases", _allow(["uv"], ["tree"])),
        ("pip list -u -f https://github.com/a/b/releases", _allow(["pip"], ["list"])),
        ("pip list --k subprocess", _allow(["pip"], ["list"])),
        ("python -m pip list --k=subprocess", _allow(["python"], ["list"])),
    ],
)
def test_option_spellings_the_review_measured(line: str, rule: dict[str, Any]) -> None:
    for machine in MACHINES:
        assert not _rule_allows(rule, line, machine), (line, machine)
    assert any(g.startswith("redirecting-option") for g in _gray(line)), _gray(line)


@pytest.mark.parametrize(
    ("line", "rule"),
    [
        ("npm ls --json", _allow(["npm"], ["ls"])),
        ("npm ls --global", _allow(["npm"], ["ls"])),
        ("npm ls -a", _allow(["npm"], ["ls"])),
        # one letter is the short option, not an abbreviation (``--g`` would start --globalconfig)
        ("npm ls -g", _allow(["npm"], ["ls"])),
        ("npm ls -v", _allow(["npm"], ["ls"])),
        ("npm ls --depth 0", _allow(["npm"], ["ls"])),
        ("uv tree --depth 1", _allow(["uv"], ["tree"])),
        ("pip list -o", _allow(["pip"], ["list"])),
        ("pip list --format=json", _allow(["pip"], ["list"])),
    ],
)
def test_everyday_option_spellings_stay_allowed(line: str, rule: dict[str, Any]) -> None:
    assert _rule_allows(rule, line), line


def test_uv_short_find_links_records_its_host_or_directory() -> None:
    acts = _actions("uv tree -f https://github.com/a/b")
    assert any("github.com" in a.domains for a in acts), [a.domains for a in acts]
    # the table reads the value: a local directory of wheels is a path read
    assert "read:/home/testuser/proj/wheels" in _paths("uv tree -f wheels")


def test_abbreviation_of_one_letter() -> None:
    names = frozenset({"--keyring-provider", "--index-url"})
    assert programs._abbreviates("--k", names)
    assert not programs._abbreviates("--", names)
    assert not programs._abbreviates("-k", names)
    assert not programs._abbreviates("--x", names)


# ------------------------------------------------- R51-6, R51-11: python


def test_a_script_before_m_pip_is_read() -> None:
    # measured on the review: Python ran .env.staging and printed a line of it in the traceback
    for line in ("python .env.local -mpip list", "python3 -B .env.local -m pip freeze"):
        assert _default(line) == {"deny"}, line
        assert "read:/home/testuser/proj/.env.local" in _paths(line), _paths(line)


@pytest.mark.parametrize(
    "line", ["python -m pip list", "python -B -m pip list", "python -X dev -m pip list"]
)
def test_python_m_pip_keeps_its_reading(line: str) -> None:
    acts = _actions(line)
    assert [a.subcommand for a in acts if a.program == "python"] == ["list"], line
    assert not _paths(line), _paths(line)


def test_script_before_module() -> None:
    def words(*texts: str) -> list[Any]:
        from boundkeep.normalize.model import Word

        return [Word(t) for t in texts]

    assert programs._script_before_module(words(".env", "-m", "pip"))
    assert programs._script_before_module(words("-B", "x.py", "-m", "pip"))
    assert programs._script_before_module(words("--", "x.py"))
    assert not programs._script_before_module(words("-m", "pip", "x"))
    assert not programs._script_before_module(words("-Bm", "pip"))
    assert not programs._script_before_module(words("-X", "dev", "-m", "pip"))
    assert not programs._script_before_module(words("-c", "x", "y"))
    assert not programs._script_before_module(words("--check-hash-based-pycs", "never", "-m", "p"))
    from boundkeep.normalize.model import Word

    # a word with an expansion may stand for options: the reading stays the module's
    assert not programs._script_before_module([Word("$X", expands=True), *words("-m", "pip")])


@pytest.mark.parametrize(
    "line",
    [
        "python --check-hash-based-pycs -m pip list -i http://127.0.0.1:9/s",
        "python --check-hash-based-pycs always -m pip list -i http://127.0.0.1:9/s",
    ],
)
def test_check_hash_based_pycs_takes_only_its_values(line: str) -> None:
    assert "redirecting-option:-i" in _gray(line), _gray(line)


@pytest.mark.parametrize(
    "line",
    [
        "python --check-hash-based-pycs --check-hash-based-pycs default -m pip list --outdated",
        "python --check-hash-based-pycs -m pip list",
        "python --check-hash-based-pycs=always -m pip list",
        "python -B --check-hash-based-pycs",
    ],
)
def test_a_line_python_refuses_is_gray(line: str) -> None:
    # measured: Python exits 2 ("must be one of 'default', 'always', or 'never'")
    assert "python-option-invalid" in _gray(line), _gray(line)
    assert not _rule_allows(_allow(["python"], ["list"]), line)


@pytest.mark.parametrize(
    "line",
    [
        "python --check-hash-based-pycs never -m pip list",
        "python -c 'x' --check-hash-based-pycs",
        "python x.py --check-hash-based-pycs",
        "python -X dev --check-hash-based-pycs always -m pip list",
    ],
)
def test_a_line_python_accepts_is_not_marked_invalid(line: str) -> None:
    assert "python-option-invalid" not in _gray(line), _gray(line)


# ------------------------------------------------- R51-9, R51-10: runners and cargo


def test_a_runner_with_combined_short_options_is_peeled() -> None:
    gray = _gray("uvx -qp 3.12 ruff check")
    assert "runner-option-value" in gray, gray
    assert not any(g.startswith("wrapper-options") for g in gray), gray
    assert not _sent("uvx -qp 3.12 ruff check")
    assert _default("uv run -qq cat .env.local") == {"deny"}
    assert [a.program for a in _actions("uv run -qq cat .env.local")] == ["cat"]
    assert [a.program for a in _actions("uv run --no-sources cat notes.txt")] == ["cat"]


def test_an_unknown_letter_stays_unsure() -> None:
    assert "wrapper-options:uvx" in _gray("uvx -qz ruff check")


def test_uv_run_with_a_short_with_fetches() -> None:
    acts = _actions("uv run -qw rich pytest -q")
    assert any("uv-run-remote" in a.wrappers for a in acts), [a.wrappers for a in acts]


def test_combined_short() -> None:
    values, flags = frozenset({"-p", "-i"}), frozenset({"-q", "-v"})
    assert programs._combined_short("-qp", values, flags) == 2
    assert programs._combined_short("-qp3.12", values, flags) == 1
    assert programs._combined_short("-qq", values, flags) == 1
    assert programs._combined_short("-qz", values, flags) is None
    assert programs._combined_short("-q", values, flags) is None
    assert programs._combined_short("--qp", values, flags) is None


def test_cargo_with_a_toolchain_directory_is_gray() -> None:
    acts = _actions("cargo +C:/Users/testuser/tc metadata")
    assert "toolchain-path" in _gray("cargo +C:/Users/testuser/tc metadata")
    assert any("exec" in a.risk_tags for a in acts)
    assert "toolchain-path" not in _gray("cargo +stable tree")
    assert "toolchain-path" not in _gray("cargo +1.80.0 tree")


# ------------------------------------------------- R51-7: a constant in PowerShell parentheses


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("('a.txt')", "a.txt"),
        ('("C:\\Users\\me\\.profile")', "C:\\Users\\me\\.profile"),
        ("( [string]'.env' )", ".env"),
        ("('it''s')", "it's"),
        ('("$x")', None),
        ("('a' + 'b')", None),
        ("(Get-Item x)", None),
    ],
)
def test_paren_constant(text: str, expected: str | None) -> None:
    assert pscmd._paren_constant(text) == expected


@needs_ps
def test_a_parenthesised_path_is_judged_as_the_path() -> None:
    line = 'Add-Content -Path ("C:\\Users\\testuser\\.profile") x'
    assert _default(line, ("windows",), "PowerShell") == {"deny"}
    assert "ps-dynamic-value:ParenExpressionAst" in _gray(line, "windows", "PowerShell")
    assert _default("Get-Content ([string]'.env')", ("windows",), "PowerShell") == {"deny"}
    concatenated = "Add-Content -Path ('C:\\Users\\testuser\\.pro' + 'file') x"
    assert "allow" not in _default(concatenated, ("windows",), "PowerShell")


# ------------------------------------------------- R51-8, R51-12: doctor


def test_path_entries_split_as_cmd_splits_them(tmp_path: Path) -> None:
    sep = os.pathsep
    one, two = tmp_path / "one", tmp_path / f"t{sep}x"
    value = f'rel{sep}..{sep}{sep}"{two}"{sep}{one}'
    assert doctor._path_entries(value) == [str(two), str(one)]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows program search")
def test_on_path_never_uses_shutil_which_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Python 3.11's shutil.which searches the current directory first (measured on the review)
    here = tmp_path / "here"
    here.mkdir()
    (here / "zzbk52.exe").write_bytes(b"")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    monkeypatch.chdir(here)
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setattr("boundkeep.doctor.shutil.which", lambda *a, **k: ".\\zzbk52.exe")
    assert doctor._on_path("zzbk52") is None
    (bindir / "zzbk52.exe").write_bytes(b"")
    found = doctor._on_path("zzbk52")
    assert found is not None
    assert found.lower() == str(bindir / "zzbk52.exe").lower()  # (PATHEXT spells .EXE)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PATH quoting")
def test_a_quoted_entry_with_a_semicolon_is_one_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    whole = tmp_path / "tools;extra"
    whole.mkdir()
    front = tmp_path / "tools"
    front.mkdir()
    (front / "zzbkhalf.cmd").write_text("@echo half\r\n", encoding="utf-8")
    monkeypatch.setenv("PATH", f'"{whole}"')
    assert doctor._on_path("zzbkhalf") is None  # revision 51 found the front part's program


def test_child_env_keeps_absolute_path_entries_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sep = os.pathsep
    monkeypatch.setenv("PATH", f"rel{sep}..{sep}{tmp_path}")
    env = doctor._child_env()
    key = "PATH" if "PATH" in env else "Path"
    assert env[key] == str(tmp_path)


class _Sticky:
    """A temporary directory whose removal fails, as when a child still runs in it."""

    def __init__(self, base: Path, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.name = str(base / "sticky")

    def __enter__(self) -> str:
        os.makedirs(self.name, exist_ok=True)
        return self.name

    def __exit__(self, *exc: object) -> None:
        if not self.kwargs.get("ignore_cleanup_errors"):
            raise PermissionError("in use")


def test_run_version_survives_a_directory_it_cannot_remove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "boundkeep.doctor.tempfile.TemporaryDirectory", lambda **k: _Sticky(tmp_path, **k)
    )
    done = subprocess.CompletedProcess(["x"], 0, b"9.9.9 (Claude Code)\n", b"")
    monkeypatch.setattr("boundkeep.doctor.subprocess.run", lambda *a, **k: done)
    assert doctor._run_version("claude") == "9.9.9 (Claude Code)"


def test_ask_git_asks_nothing_from_a_directory_with_a_path_separator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    odd = tmp_path / f"t{os.pathsep}x"
    odd.mkdir()
    monkeypatch.setattr(
        "boundkeep.doctor.tempfile.TemporaryDirectory", lambda **k: _Sticky(odd, **k)
    )
    monkeypatch.setattr(doctor, "_on_path", lambda name: "git")
    monkeypatch.setattr(doctor, "_run_git", lambda *a, **k: pytest.fail("git was asked"))
    assert doctor._ask_git(["--version"]) is None


# ------------------------------------------------- R51-14: shadowed


_EXTRA = (
    "  - id: ask-wget\n    tool: [Bash]\n    match: { program: wget }\n    action: ask\n"
    "    reason: r\n"
)
_POLICY = MINI.replace("tests:\n", _EXTRA + "tests:\n")
_CAT = {
    "id": "allow-cat",
    "tool": ["Bash"],
    "match": {"program": "cat", "path_inside_project": True},
    "action": "allow",
}
_MISSES = [bash("head a.txt", "gray"), bash("git status", "allow"), bash("wc a.txt", "gray")]


def _shadowed(rules: list[dict[str, Any]], tests: list[dict[str, Any]], policy: str) -> list[str]:
    report = shared_run(rules, tests, policy=policy)
    return [f.message for f in report.findings if f.code == "shadowed"]


def test_a_partial_shadow_counts_only_the_rules_on_its_own_action() -> None:
    said = _shadowed(
        [_CAT],
        [
            bash("cat a.txt", "allow"),
            bash("cat b.txt", "allow"),
            bash("cat .env", "deny"),
            bash("cat c.txt | zork", "gray"),
            bash("cat d.txt && wget https://h.example/z", "ask"),
            *_MISSES,
        ],
        _POLICY,
    )
    assert len(said) == 1, said
    assert "matches 5 tests; a stricter rule overrules it on 1 test (#3)" in said[0], said
    assert "another command of the same line decides on 2 tests (#4, #5)" in said[0], said


def test_only_other_commands_make_no_partial_shadow() -> None:
    said = _shadowed(
        [_CAT],
        [
            bash("cat a.txt", "allow"),
            bash("cat c.txt | zork", "gray"),
            bash("cat d.txt && wget https://h.example/z", "ask"),
            *_MISSES,
        ],
        _POLICY,
    )
    assert said == [], said


def test_a_rule_on_one_machine_is_named_with_the_machine() -> None:
    deny = (
        "  - { id: deny-cat-w, tool: [Bash], platform: [windows], match: { program: cat }, "
        "action: deny, reason: r }\n"
    )
    said = _shadowed(
        [_CAT],
        [bash(f"cat {c}.txt | zork", "gray") for c in "abc"] + _MISSES,
        _POLICY.replace("tests:\n", deny + "tests:\n"),
    )
    assert len(said) == 1, said
    assert "by deny-cat-w (already in the policy) on windows" in said[0], said
    assert "decides instead on 3 tests (#1, #2, #3) on posix" in said[0], said


def test_the_canary_is_not_named_as_a_rule_to_edit() -> None:
    said = _shadowed(
        [_CAT], [bash(f"cat {c}.txt BOUNDKEEP_CANARY", "deny") for c in "abc"] + _MISSES, _POLICY
    )
    assert len(said) == 1, said
    assert "m0-canary" not in said[0], said
    assert "BOUNDKEEP_CANARY" in said[0], said
    assert "edit the policy file" not in said[0], said


def test_own_companions_are_judged_on_the_rules_own_action() -> None:
    allow = {
        "id": "allow-npm-test",
        "tool": ["Bash"],
        "match": {"program": "npm", "subcommand": "test"},
        "action": "allow",
    }
    companions = [
        {
            "id": "ask-npm-test-after-untrusted",
            "tool": ["Bash"],
            "match": {"program": "npm", "subcommand": "test", "session_read_untrusted": True},
            "action": "ask",
            "reason": "t",
        },
        {
            "id": "ask-npm-test-in-marked-project",
            "tool": ["Bash"],
            "match": {
                "program": "npm",
                "subcommand": "test",
                "project_written_after_untrusted": True,
            },
            "action": "ask",
            "reason": "m",
        },
    ]
    tests = [
        bash("npm test -- k && wget https://h.example/q", "ask", tainted=True),
        bash("npm test -- k && wget https://h.example/q", "ask", project_marked=True),
        bash("npm test", "allow"),
        bash("npm test -- m", "ask", tainted=True),
        bash("npm test -- n", "ask", project_marked=True),
        bash("npm ci", "gray"),
        bash("npm run lint", "gray"),
        bash("npm pack", "gray"),
    ]
    said = _shadowed([allow, *companions], tests, _POLICY)
    assert not any("allow-npm-test'" in s and "ask-npm-test-after-untrusted" in s for s in said), (
        said
    )
    # a run its own companion overrules on its action is left out, even when another command of
    # the line has a rule of its own (revision 51 counted it as decided by another command)
    ask_q = (
        '  - { id: ask-npm-q, tool: [Bash], match: { program: npm, flags_any: ["-q"] }, '
        "action: ask, reason: q }\n"
    )
    tests = [
        bash("npm test", "allow"),
        bash("npm test -q", "ask"),
        bash("npm test -- k && wget https://h.example/q", "ask", tainted=True),
        bash("npm test -- m", "ask", tainted=True),
        bash("npm test -- n", "ask", project_marked=True),
        bash("npm ci", "gray"),
        bash("npm run lint", "gray"),
        bash("npm pack", "gray"),
    ]
    said = _shadowed([allow, *companions], tests, _POLICY.replace("tests:\n", ask_q + "tests:\n"))
    mine = [s for s in said if "rule 'allow-npm-test'" in s]
    assert len(mine) == 1, said
    assert "matches 2 tests; a stricter rule overrules it on 1 test (#2)" in mine[0], mine
    assert "another command" not in mine[0], mine
    assert "(not counting its companion rules)" in mine[0], mine
