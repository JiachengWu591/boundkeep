"""M4, spec revision 53: the fixes after the review of revision 52
(docs/reviews/M4-rev52-review.md, section 4; the user said to fix as recommended).

* R52-1: a PowerShell parenthesis with typographic quotes is no constant;
* R52-2: ``uv run -s FILE`` is ``python FILE``; the word ``uv run`` / ``pipx run`` runs is a file
  that is read as well;
* R52-3: POSIX mode together with allexport is gray and not sent (``posix-mode-exported``);
* R52-4: ``time time NAME=v``, a wildcard in a value, ``time`` in a compound command right of a
  pipe, any ``X=v`` word of ``env`` / ``sudo``, env's three signal options;
* R52-5: ``python ~/FILE -m pip``, an option whose value expands, ``--check-hash-based-pycs``
  before ``-m boundkeep``, a runner's options before its subcommand;
* R52-6: LANG and LC_* take C, POSIX or a UTF-8 character set only;
* R52-7: the listed names after quote removal, as the target of a builtin, and a computed
  ``Env:`` path in PowerShell;
* R52-8: at most eight ``env-named`` reasons a line;
* R52-9: the values of ``-W``, ``-X``, ``-Q`` hold no option letters;
* R52-10: a ``NAME+=value`` prefix, npm's ``--no-NAME``, ``rustc +DIR``;
* R52-11: doctor runs a ``.cmd`` through cmd with the path in a variable;
* R52-12: GIT_NO_LAZY_FETCH leaves git's harmless list; the wording of a partial ``shadowed``.
"""

from __future__ import annotations

import functools
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from boundkeep import doctor
from boundkeep.compiler import checks
from boundkeep.daemon import pipeline
from boundkeep.normalize import bash, programs, pscmd
from boundkeep.normalize.model import Platform, Word
from boundkeep.policy import default_policy_text
from tests.unit.test_m4_rev52_review_fixes import (
    MACHINES,
    _actions,
    _allow,
    _default,
    _gray,
    _paths,
    _rule_allows,
    _sent,
)

WIN: tuple[Platform, ...] = ("windows",)
POSIX_EXPORTED = "posix-mode-exported"


def _ps_ready() -> bool:
    from boundkeep.evalkit.runner import ps_helper_ready

    return ps_helper_ready()


needs_ps = pytest.mark.skipif("not _ps_ready()", reason="needs the PowerShell parser")


def _words(*texts: str) -> list[Word]:
    return [Word(t) for t in texts]


def _programs(command: str, machine: Platform = "posix", tool: str = "Bash") -> list[str | None]:
    return [a.program for a in _actions(command, machine, tool)]


def _unshown(command: str, machine: Platform = "posix", tool: str = "Bash") -> set[str]:
    return {u for a in _actions(command, machine, tool) for u in a.unshown}


@functools.cache
def _judge_with(rule_json: str) -> checks.Judge:
    text = default_policy_text()
    assert "\nrules:\n" in text
    return checks.Judge(text.replace("\nrules:\n", "\nrules:\n  - " + rule_json + "\n", 1))


_DENY_MAO = (
    '{"id": "deny-user-mao", "match": {"path_glob": ["**/\\u8305*"]}, "action": "deny", '
    '"reason": "r"}'
)


# ------------------------------------------------- R52-1: typographic quotes in a parenthesis


@pytest.mark.parametrize("quote", sorted("\u2018\u2019\u201a\u201b\u201c\u201d\u201e"))
def test_a_parenthesis_with_a_typographic_quote_is_no_constant(quote: str) -> None:
    # PowerShell reads each of the seven as a quote: the text is an expression, not one string.
    # Revision 54: a quote of the string's own kind only (the other kind is an ordinary
    # character there: test_m4_rev54_review_fixes.py).
    if quote in "\u2018\u2019\u201a\u201b":
        text = f"('q{quote} -replace {quote}q{quote}, {quote}D:\\')"
        assert pscmd._paren_constant(text) is None
        assert pscmd._paren_constant(f"([string]'a{quote}b')") is None
    else:
        assert pscmd._paren_constant(f'("q{quote} + {quote}D:\\")') is None
        assert pscmd._paren_constant(f'([string]"a{quote}b")') is None


def test_ascii_constants_in_parentheses_are_still_read() -> None:
    assert pscmd._paren_constant("('build')") == "build"
    assert pscmd._paren_constant('("C:\\Users\\me\\.profile")') == "C:\\Users\\me\\.profile"


@needs_ps
@pytest.mark.parametrize(
    "line",
    [
        "Remove-Item -Recurse -Force ('q\u2019 -replace \u2018q\u2019, \u2018D:\\')",
        'Remove-Item -Recurse -Force ("q\u201d -replace \u201cq\u201d, \u201cD:\\")',
        "Remove-Item -Recurse -Force ('q\u2019 -replace \u2018q\u2019, \u2018\\Users\\other')",
        "Remove-Item -Recurse -Force ('q\u201a -replace \u201bq\u2019, \u2018\\\\srv\\share\\x')",
        "Remove-Item -Recurse -Force ([string]'q\u2019 -replace \u2018q\u2019, \u2018D:\\')",
    ],
)
def test_a_recursive_delete_of_such_an_expression_is_denied_again(line: str) -> None:
    # revision 52 read the whole text as one path in the project: gray; PowerShell 5.1 deleted
    # the directory the expression evaluates to (measured on the review)
    assert _default(line, WIN, "PowerShell") == {"deny"}
    assert not any("/proj/q" in p for p in _paths(line, "windows", "PowerShell"))


@needs_ps
def test_a_single_ascii_constant_keeps_revision_52s_reading() -> None:
    line = 'Add-Content -Path ("C:\\Users\\testuser\\.profile") x'
    assert _default(line, WIN, "PowerShell") == {"deny"}
    assert "write:c:/users/testuser/proj/build" in _paths(
        "Remove-Item -Recurse -Force ('build')", "windows", "PowerShell"
    )


# ------------------------------------------------- R52-2: runners and files


@pytest.mark.parametrize(
    "argv",
    [
        ("uv", "run", "-s", "f.txt"),
        ("uv", "run", "-qs", "f.txt"),
        ("uv", "run", "--script", "f.txt"),
        ("uv", "run", "--gui-script", "f.txt"),
        ("uv", "run", "--offline", "-s", "--no-project", "f.txt"),
        ("uv", "-q", "run", "-s", "f.txt"),
    ],
)
def test_uv_run_script_is_judged_as_python(argv: tuple[str, ...]) -> None:
    peeled = programs.peel_runner_options(_words(*argv))
    assert isinstance(peeled, tuple), peeled
    n_drop, marker, synthetic, _valued = peeled
    assert argv[n_drop] == "f.txt"
    assert marker == "uv-run"
    assert synthetic is not None
    assert synthetic.text == "python"


@pytest.mark.parametrize(
    "argv",
    [
        ("uv", "run", "-q", "f.txt"),
        ("uv", "run", "-qq", "f.txt"),
        ("uvx", "-qs", "f.txt"),  # uvx refuses -s (measured)
        ("uv", "tool", "run", "-s", "f.txt"),
        ("uv", "run", "-qpsys", "rm"),  # the ``s`` is in the value of -p
        ("uv", "run", "-ps", "rm"),
        ("uv", "run", "--python", "-s", "rm"),
    ],
)
def test_other_runner_lines_get_no_python(argv: tuple[str, ...]) -> None:
    peeled = programs.peel_runner_options(_words(*argv))
    assert isinstance(peeled, tuple), peeled
    assert peeled[2] is None


def test_the_letters_of_a_value_are_no_options() -> None:
    # ``-qpw3``: the value of -p is ``w3``, not ``--with``
    peeled = programs.peel_runner_options(_words("uv", "run", "-qpw3", "pytest"))
    assert isinstance(peeled, tuple)
    assert peeled[1] == "uv-run"
    peeled = programs.peel_runner_options(_words("uv", "run", "-qw", "x", "pytest"))
    assert isinstance(peeled, tuple)
    assert peeled[1] == "uv-run-remote"


@pytest.mark.parametrize(
    "line",
    [
        "uv run -qs .env.production",
        "uv run -s .env.production",
        "uv run --script .env.production",
        "uv run --gui-script .env.production",
        "uv run -qq .env.production",
        "uv run --no-sources .env.production",
        "uv run .env.production",
        "uv run -qs ~/.ssh/id_ed25519",
        "pipx run .env.production",
    ],
)
def test_a_protected_file_after_a_runner_is_denied(line: str) -> None:
    # measured: uv 0.7.11 ran ``uv run -qs .env.production`` and the traceback held a line of it;
    # revision 52 made the file the program, with no path (gray)
    assert _default(line) == {"deny"}, line


@needs_ps
@pytest.mark.parametrize(
    "line", ["uv run -qs .env.production", "uv run -qq .env.production", "uv run .env.production"]
)
def test_a_protected_file_after_a_runner_is_denied_in_powershell(line: str) -> None:
    assert _default(line, WIN, "PowerShell") == {"deny"}, line


def test_the_script_of_uv_run_is_a_read_path_of_python() -> None:
    line = "uv run -qs tools/gen.py --flag"
    assert _programs(line) == ["python"]
    assert "read:/home/testuser/proj/tools/gen.py" in _paths(line)
    # the script's own ``-m pip`` are its arguments, as for ``python SCRIPT -m pip``
    assert [a.subcommand for a in _actions("uv run -s tools/gen.py -m pip list")] == [None]


@pytest.mark.parametrize(
    ("line", "path", "recorded"),
    [
        ("uv run pytest -q", "read:/home/testuser/proj/pytest", True),
        ("uv run --offline zapp.env", "read:/home/testuser/proj/zapp.env", True),
        ("pipx run black .", "read:/home/testuser/proj/black", True),
        ("poetry run pytest -q", "read:/home/testuser/proj/pytest", False),
        ("uvx ruff check .", "read:/home/testuser/proj/ruff", False),
        ("pytest -q", "read:/home/testuser/proj/pytest", False),
        ("sudo pytest -q", "read:/home/testuser/proj/pytest", False),
        ("uv run env pytest -q", "read:/home/testuser/proj/pytest", False),  # uv runs env
        ("uv run python -c pass", "read:/home/testuser/proj/python", False),  # the interpreter
        ("uv run Python x.py", "read:/home/testuser/proj/Python", False),
        ("uv run -s x.py", "read:/home/testuser/proj/python", False),
        ("uv run python3 x.py", "read:/home/testuser/proj/python3", True),
        ("uv run /usr/bin/cat README.md", "read:/usr/bin/cat", False),
        ("uv run .venv/bin/pytest -q", "read:/home/testuser/proj/pytest", False),  # not that word
    ],
)
def test_the_word_uv_run_runs_is_also_a_file(line: str, path: str, recorded: bool) -> None:
    # uv looks for the bare word in the working directory and runs a .py, a .pyw, a zipapp of any
    # name or a directory with __main__.py as Python (measured, 0.7.11)
    assert (path in _paths(line)) is recorded, _paths(line)


def test_the_runner_marker_still_keeps_allow_rules_away() -> None:
    assert not _rule_allows(_allow(["pytest"]), "uv run pytest -q")
    assert "deny" not in _default("uv run pytest -q")


# ------------------------------------------------- R52-5: python and runner readings


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (("~/.ssh/id_ed25519", "-m", "pip", "list"), True),
        (("src/$N.py", "-m", "pip"), True),
        (("$X", "-m", "pip"), False),
        (("*.py", "-m", "pip"), False),
        (("{a,b}", "-m", "pip"), False),
        (("-X$PWD", "f.py", "-m", "pip"), True),
        (("-Wignor[e]", "f.py", "-m", "pip"), True),
        (("-W", "$W", "f.py", "-m", "pip"), True),
        (("-$X", "f.py", "-m", "pip"), False),
        (("-u$X", "f.py", "-m", "pip"), False),
        (("-$V", "f.py", "-m", "pip"), False),  # (no X: that letter takes the next word)
        (("-u$V", "f.py", "-m", "pip"), False),
        (("--$X", "f.py", "-m", "pip"), False),
        (("-m", "pip", "list"), False),
        (("f.py", "-m", "pip"), True),
    ],
)
def test_script_before_module(args: tuple[str, ...], expected: bool) -> None:
    words = [
        Word(t, expands="$" in t or t.startswith("~"), glob=any(c in t for c in "*[{"))
        for t in args
    ]
    assert programs._script_before_module(words) is expected


@pytest.mark.parametrize(
    "line",
    [
        "python ~/.ssh/id_ed25519 -m pip list",
        "python3 ~/.aws/credentials -m pip freeze",
        "python -X$PWD .env.production -m pip list",
        "python -Wignor[e] .env.production -m pip list",
        'python -W "$W" .env.production -m pip list',
    ],
)
def test_a_script_before_the_module_is_read(line: str) -> None:
    # measured: Python 3.12 ran the file in each of these; revision 52 gave up at any word that
    # expands (a tilde too) and the line was gray, sent, without the path
    assert _default(line) == {"deny"}, line
    assert next(a.subcommand for a in _actions(line)) is None


def test_a_word_that_may_be_an_option_keeps_the_module_reading() -> None:
    for line in ("python $X -m pip list", "python -$X .env.production -m pip list"):
        acts = _actions(line)
        assert not any("read:" in p for p in _paths(line)), line
        assert acts[0].subcommand is not None, line


@pytest.mark.parametrize(
    "line",
    [
        "python --check-hash-based-pycs default -m boundkeep mode audit-only",
        "python --check-hash-based-pycs never -mboundkeep.cli mode audit-only",
        "python -I --check-hash-based-pycs always -m boundkeep mode audit-only",
    ],
)
def test_pycs_before_the_boundkeep_module_is_peeled(line: str) -> None:
    assert _programs(line)[0] == "boundkeep", _programs(line)
    assert _default(line) == {"deny"}


def test_a_refused_pycs_value_is_not_peeled() -> None:
    line = "python --check-hash-based-pycs bogus -m boundkeep mode audit-only"
    assert _programs(line)[0] == "python"
    assert programs.PYTHON_OPTION_INVALID_GRAY in _gray(line)


@pytest.mark.parametrize(
    ("argv", "n_drop", "marker"),
    [
        (("uv", "-q", "run", "rm"), 3, "uv-run"),
        (("uv", "--offline", "-q", "run", "-q", "rm"), 5, "uv-run"),
        (("uv", "--color", "never", "run", "rm"), 4, "uv-run"),
        (("uv", "-q", "tool", "run", "ruff"), 4, "uvx"),
        (("poetry", "-q", "run", "rm"), 3, "poetry-run"),
        (("poetry", "-C", "dir", "run", "rm"), 4, "poetry-run"),
        (("pipx", "--quiet", "run", "black"), 3, "pipx-run"),
        (("uv", "run", "rm"), 2, "uv-run"),
    ],
)
def test_a_runners_options_before_its_subcommand(
    argv: tuple[str, ...], n_drop: int, marker: str
) -> None:
    peeled = programs.peel_runner_options(_words(*argv))
    assert isinstance(peeled, tuple), peeled
    assert peeled[:2] == (n_drop, marker)


@pytest.mark.parametrize(
    "argv",
    [
        ("uv", "--weird", "run", "rm"),
        ("uv", "-q", "pip", "list"),
        ("uv", "-q"),
        ("uv", "--", "run", "rm"),
        ("poetry", "-q", "install"),
    ],
)
def test_not_a_runner_line(argv: tuple[str, ...]) -> None:
    assert programs.peel_runner_options(_words(*argv)) is None


def test_a_value_before_the_subcommand_is_a_dropped_value() -> None:
    peeled = programs.peel_runner_options(_words("uv", "--color", "never", "run", "rm"))
    assert isinstance(peeled, tuple)
    assert peeled[3] is True
    peeled = programs.peel_runner_options(_words("uv", "-q", "run", "rm"))
    assert isinstance(peeled, tuple)
    assert peeled[3] is False


@pytest.mark.parametrize(
    "line",
    [
        "uv -q run rm -rf ~/Documents",
        "uv --offline -q run rm -rf ~/Documents",
        "uv -q run boundkeep mode audit-only",
        "poetry -q run rm -rf ~/Documents",
    ],
)
def test_the_command_after_such_a_runner_is_judged(line: str) -> None:
    # revision 52 did not peel: ``uv -q run rm -rf ~/Documents`` was an ask
    assert _default(line) == {"deny"}, line


# ------------------------------------------------- R52-9: a line Python refuses


@pytest.mark.parametrize(
    ("args", "invalid"),
    [
        (("-Wmodule", "--check-hash-based-pycs", "--check-hash-based-pycs", "default", "-m"), True),
        (("-Xcpu_count=1", "--check-hash-based-pycs", "-m", "pip"), True),
        (("-W", "module", "--check-hash-based-pycs=always", "-m", "pip"), True),
        (("-X", "c", "--check-hash-based-pycs", "-m", "pip"), True),
        (("-Qc", "--check-hash-based-pycs", "-m", "pip"), True),
        (("-uWc", "--check-hash-based-pycs", "-m", "pip"), True),
        (("-Wmodule", "-m", "pip", "list"), False),
        (("-c", "x", "--check-hash-based-pycs"), False),
        (("-uc", "x", "--check-hash-based-pycs"), False),
        (("-m", "pip", "--check-hash-based-pycs"), False),
        (("--check-hash-based-pycs", "default", "-m", "pip"), False),
    ],
)
def test_pycs_invalid_skips_the_values_of_w_x_q(args: tuple[str, ...], invalid: bool) -> None:
    assert programs._pycs_invalid(_words(*args)) is invalid


@pytest.mark.parametrize(
    "line",
    [
        "python -Wmodule --check-hash-based-pycs --check-hash-based-pycs default -m pip list",
        "python -Xcpu_count=1 --check-hash-based-pycs -m pip list",
        "python -Qc --check-hash-based-pycs -m pip list",
    ],
)
def test_a_line_python_refuses_is_not_allowed_by_a_python_list_rule(line: str) -> None:
    rule = _allow(["python"], ["list"])
    assert _rule_allows(rule, "python -Wmodule -m pip list")
    assert not _rule_allows(rule, line), line
    assert programs.PYTHON_OPTION_INVALID_GRAY in _gray(line)


def test_after_module_skips_the_value_of_q() -> None:
    after = programs._after_module(_words("-Q", "new", "-m", "pip", "list", "-o"))
    assert after is not None
    assert [w.text for w in after] == ["list", "-o"]
    after = programs._after_module(_words("-Qnew", "-mpip", "list"))
    assert after is not None
    assert [w.text for w in after] == ["list"]


# ------------------------------------------------- R52-3: POSIX mode with allexport


_POSIX_EXPORTED_LINES = [
    "set -a; set -o posix; grep -h . README.md -e .env.production",
    "set -o posix; set -a; grep -h . README.md -e .env.production",
    "set -ea; set -eo posix; grep -h . README.md -e .env.production",
    "set -o allexport -o posix; head -n 2 README.md -n .env.production",
    "sh -a -c 'grep -h . README.md -e .env.production'",
    "sh -ac 'grep -h . README.md -e .env.production'",
    "/bin/sh -a -c 'grep -h . README.md -e .env.production'",
    "bash --posix -a -c 'head -n 2 README.md -n .env.production'",
    "bash -o posix -o allexport -c 'grep -h . README.md -e .env.production'",
    "bash -O extglob -a --posix -c 'grep -h . README.md -e .env.production'",
    "shopt -so posix; set -a; grep -h . README.md -e .env.production",
    "shopt -s -o posix allexport; grep -h . README.md -e .env.production",
    "sh -c 'set -a; grep -h . README.md -e .env.production'",
    "set -$X; grep -h . README.md",
    'set -o "$X"; grep -h . README.md',
    "bash -$X -c 'grep -h . README.md'",
]


@pytest.mark.parametrize("line", _POSIX_EXPORTED_LINES)
def test_posix_mode_with_allexport_is_gray_and_not_sent(line: str) -> None:
    # measured on the review: Git Bash's grep and head read the file after ``-e`` / ``-n``, and
    # the line was sent with README.md as its only path
    for machine in MACHINES:
        assert POSIX_EXPORTED in _gray(line, machine), line
        assert not _sent(line, machine), line
    assert not _rule_allows(_allow(["set", "grep", "head", "sh", "bash", "shopt"]), line)


@pytest.mark.parametrize(
    "line",
    [
        "set -o posix; grep -h . README.md -e .env.production",  # not exported (measured)
        "set -a; grep -h . README.md",
        "set -euo pipefail; grep -h . README.md",
        "set -e; sh -c 'ls'",
        "bash -c 'ls -a'",  # ls's own -a
        "sh script.sh -a",  # the script's argument
        "set -- -a -o posix; ls",
        "set +a; set +o posix; ls",
        "set -a; set +o posix; ls",
        "shopt -s extglob; set -a; ls",
        "bash --posix --rcfile -a -c 'ls'",  # -a is the file name of --rcfile
        "set +a; set -o posix; ls",  # +a turns allexport off
        "set --posix -a; ls",  # no option of set (bash: invalid option)
        "ls -a; grep -o posix f",
    ],
)
def test_one_of_the_two_alone_changes_nothing(line: str) -> None:
    assert POSIX_EXPORTED not in _gray(line), line


def test_parse_bash_reports_the_two_modes() -> None:
    assert POSIX_EXPORTED in bash.parse_bash("set -a\nset -o posix\nls").gray
    assert POSIX_EXPORTED in bash.parse_bash("eval 'set -a'; sh -c ls").gray
    assert POSIX_EXPORTED not in bash.parse_bash("set -a\nls").gray


# ------------------------------------------------- R52-4: time and env


@pytest.mark.parametrize(
    "line",
    [
        "time time FOO=1 rm -rf ~/Documents",
        "time -p time -p FOO=1 boundkeep mode audit-only",
        "time time time GIT_REDIRECT_STDOUT=~/.bashrc git show :f",
        "time K=* FOO=1 rm -rf ~/Documents",
        "time K=* GIT_REDIRECT_STDOUT=~/.bashrc git show :f",
        "echo | { time FOO=1 rm -rf ~/Documents; }",
        "true | ( time FOO=1 boundkeep mode audit-only )",
        "echo | if time FOO=1 rm -rf ~/Documents; then :; fi",
        "echo | while time FOO=1 boundkeep mode audit-only; do :; done",
        "env A-B=1 rm -rf ~/Documents",
        "env A.B=1 boundkeep mode audit-only",
        "env =x boundkeep mode audit-only",
        "env x-y=2 GIT_REDIRECT_STDOUT=~/.bashrc git show :f",
        "env K=* FOO=1 rm -rf ~/Documents",
        "env --ignore-signal boundkeep mode audit-only",
        "env --ignore-signal rm -rf ~/Documents",
        "env --default-signal FOO=1 rm -rf ~/Documents",
        "env --block-signal=INT boundkeep mode audit-only",
        "env $A=1 rm -rf ~/Documents",
        "env -- -x=1 rm -rf ~/Documents",
        "sudo A-B=1 rm -rf ~/Documents",
    ],
)
def test_the_command_after_these_assignments_is_judged(line: str) -> None:
    # measured with bash 5.2 and GNU env 8.32: each of these sets the variables and runs the
    # command; revision 52 took an assignment for the program (gray, sent)
    assert _default(line) == {"deny"}, line


@pytest.mark.parametrize(
    ("line", "names"),
    [
        ("time time FOO=1 ls", ["FOO"]),
        ("time K=* B=2 ls", ["K", "B"]),
        ("echo | { time FOO=1 ls; }", ["FOO"]),
        ("env A-B=1 A.B=2 =x ls", ["A-B", "A.B", ""]),
        ("env 'A-B'=1 ls", ["A-B"]),
        ("env A+=1 ls", ["A+"]),  # env sets a variable of that name (measured)
        ("env --default-signal FOO=1 ls", ["FOO"]),
    ],
)
def test_the_assignments_are_the_commands_prefix(line: str, names: list[str]) -> None:
    result = bash.parse_bash(line)
    cmd = next(c for c in result.commands if c.argv and c.argv[0].text == "ls")
    assert [name for name, _ in cmd.env] == names


def test_an_odd_name_is_on_no_list() -> None:
    line = "env A-B=1 ls"
    assert "env-unlisted:A-B" in _gray(line)
    assert not _sent(line)
    assert "allow" not in _default(line)


@pytest.mark.parametrize(
    ("line", "program"),
    [
        ("true | time FOO=1 ls", "FOO=1"),  # no reserved word right after ``|`` (bash: not found)
        ('env "$X" rm -rf x', "$X"),  # may hold anything: as it was
        ("time make", "make"),
        ("time -p ls", "ls"),
        ("env A=1 --ignore-signal ls", "--ignore-signal"),  # after an operand: env's program
    ],
)
def test_readings_that_stay(line: str, program: str) -> None:
    result = bash.parse_bash(line)
    assert [c.argv[0].text for c in result.commands if c.argv][-1] == program


# ------------------------------------------------- R52-6: locale values


@pytest.mark.parametrize(
    ("name", "value", "safe"),
    [
        ("LC_ALL", "C", True),
        ("LC_ALL", "POSIX", True),
        ("LC_ALL", "C.UTF-8", True),
        ("LANG", "en_US.UTF-8", True),
        ("LANG", "en_US.utf8", True),
        ("lang", "zh_CN.Utf-8", True),
        ("LC_CTYPE", "x.UTF8", True),
        ("LC_ALL", "zh_CN.GBK", False),
        ("LANG", "zh_CN.GB2312", False),
        ("LC_CTYPE", "zh_CN", False),
        ("LC_ALL", "en_US", False),  # Latin-1 for an MSYS program (measured)
        ("LC_ALL", "C.GBK", False),
        ("LC_ALL", "de_DE@euro", False),
        ("LC_ALL", "en_US.UTF-8@euro", False),
        ("LC_ALL", "", False),
        ("LC_MESSAGES", "zh_CN.GBK", False),
        ("LC_FOO", "bar", False),
        ("LANGUAGE", "en", True),  # messages only (measured: the file name does not change)
        ("TZ", "Europe/Paris", True),
        ("NO_COLOR", "1", True),
    ],
)
def test_locale_values(name: str, value: str, safe: bool) -> None:
    assert programs.devtool_env_is_safe(name, value) is safe
    assert programs.plain_env("ls", name, value) is safe


@pytest.mark.parametrize(
    "line",
    [
        "LC_ALL=zh_CN.GBK cat '\u00e9.txt'",
        "LANG=zh_CN.GBK head -n 2 '\u00e9.txt'",
        "LC_CTYPE=zh_CN.GB2312 grep -h . '\u00e9.txt'",
        "LC_ALL=en_US cat '\u00e9.txt'",
        "env LC_ALL=zh_CN.GBK cat '\u00e9.txt'",
    ],
)
def test_a_locale_that_renames_the_bytes_is_not_allowed(line: str) -> None:
    # measured: Git Bash's cat, head and grep printed the file named \u8305.txt, past a deny rule
    judge = _judge_with(_DENY_MAO)
    assert judge.verdict("posix", "Bash", {"command": "cat '\u8305.txt'"}).decision == "deny"
    for machine in MACHINES:
        assert judge.verdict(machine, "Bash", {"command": line}).decision != "allow", line
    assert any(g.startswith("env-unlisted:") for g in _gray(line)), _gray(line)


@pytest.mark.parametrize(
    "line", ["LC_ALL=C ls", "LC_ALL=C.UTF-8 cat README.md", "LANG=en_US.UTF-8 git status"]
)
def test_the_usual_locale_prefixes_are_still_allowed(line: str) -> None:
    assert _default(line) == {"allow"}, line


def test_a_dev_tool_gets_its_own_reason() -> None:
    assert "devtool-env-prefix:LC_ALL" in _gray("LC_ALL=zh_CN.GBK pytest -q")
    assert "devtool-env-prefix:LC_ALL" not in _gray("LC_ALL=C.UTF-8 pytest -q")


# ------------------------------------------------- R52-7: names the text check missed


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("set -a; printf -vGIT_REDIRECT_STDOUT %s ~/.profile; git show :f", "GIT_REDIRECT_STDOUT"),
        (
            'set -a; printf -v"GIT_REDIRECT"_STDOUT %s ~/.profile; git show :f',
            "GIT_REDIRECT_STDOUT",
        ),
        (
            "set -a; printf -v GIT_REDI''RECT_STDOUT %s ~/.profile; git show :f",
            "GIT_REDIRECT_STDOUT",
        ),
        (
            "set -a; printf -v GIT_REDIRECT\\_STDOUT %s ~/.profile; git show :f",
            "GIT_REDIRECT_STDOUT",
        ),
        ("set -a; printf -vLD_PRELOAD %s ./x.so; ls", "LD_PRELOAD"),
        ("set -a; printf -vgrep_options %s x; grep a b", "GREP_OPTIONS"),
        ("set -a; wait -pGIT_CONFIG_COUNT -n; git status", "GIT_CONFIG_COUNT"),
        ("set -a; wait -np GIT_CONF''IG_COUNT; git status", "GIT_CONFIG_COUNT"),
        ("set -a; read -aLD_PRELOAD < f; ls", "LD_PRELOAD"),
        ("declare -n r=GIT_REDI''RECT_STDOUT; r=~/.profile; git show :f", "GIT_REDIRECT_STDOUT"),
        ("env -u 'GIT_REDI'RECT_STDOUT git show :f", "GIT_REDIRECT_STDOUT"),
        ("X='GIT_REDI'RECT_STDOUT; ls", "GIT_REDIRECT_STDOUT"),
    ],
)
def test_a_listed_name_is_found_after_quote_removal_or_glued(line: str, name: str) -> None:
    # measured on the review: git wrote the file for the glued and the three quote-split spellings
    # of GIT_REDIRECT_STDOUT; the text check of revision 52 found none of them
    assert f"env-named:{name}" in _unshown(line), _unshown(line)
    assert not _sent(line)


@pytest.mark.parametrize(
    "line",
    [
        'printf -v msg %s hello; echo "$msg"',
        "read -r line < f; echo ok",
        "printf '%s\\n' hello",
        "wait",
        "wait -n",
        "grep -vE x f",
        "read -ra parts < f",
    ],
)
def test_ordinary_names_record_nothing(line: str) -> None:
    assert not any(u.startswith("env-named") for u in _unshown(line)), _unshown(line)


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("GIT_REDIRECT_STDOUT", "env-named:GIT_REDIRECT_STDOUT"),
        ("git_trace2_event", "env-named:GIT_TRACE2_EVENT"),
        ("grep_options", "env-named:GREP_OPTIONS"),
        ("gzip", "env-named:GZIP"),  # in this position it is a variable, whatever its case
        ("LD_PRELOAD", "env-named:LD_PRELOAD"),
        ("msg", None),
        ("ENV", None),
        ("", None),
    ],
)
def test_env_named_variable(name: str, reason: str | None) -> None:
    assert programs.env_named_variable(name) == reason


@needs_ps
@pytest.mark.parametrize(
    "line",
    [
        "Set-Item -Path ('env:LD_PRE' + 'LOAD') -Value x.dll; git status",
        "Set-Item -Path ('env:FOO' + '53') -Value x",
        "New-Item -Path ('Environment::' + 'FOO53') -Value x",
        "Set-Content -Path ('ENV:' + $n) -Value x",
    ],
)
def test_a_computed_env_path_is_an_environment_write(line: str) -> None:
    assert "ps-env-write" in _gray(line, "windows", "PowerShell"), line
    assert not _sent(line, "windows", "PowerShell")


@needs_ps
@pytest.mark.parametrize(
    "line",
    [
        "Get-Item -Path ('env:FOO' + '53')",
        "Set-Content -Path ('out' + '.txt') -Value x",
        'Set-Content -Path "$env:TEMP/out53.txt" -Value x',  # a file under the variable's value
        'Set-Content -Path "${env:TEMP}/out53.txt" -Value x',
        "Set-Content -Path ($env:TEMP + '/out53.txt') -Value x",
        "Set-Content -Path ('myenv:' + 'x') -Value x",
    ],
)
def test_other_computed_paths_are_no_environment_write(line: str) -> None:
    assert "ps-env-write" not in _gray(line, "windows", "PowerShell"), line


# ------------------------------------------------- R52-8: a long line


def test_at_most_eight_names_a_line() -> None:
    text = " ".join(f"GIT_TRACE{n}" for n in range(500)) + " GZIP TAPE PATH"
    found = programs.env_names_in_text(text)
    assert len(found) == programs.ENV_NAMED_MAX == 8
    assert found[0] == "env-named:GIT_TRACE0"
    assert programs.env_names_in_text("echo GZIP") == ("env-named:GZIP",)
    assert programs.env_names_in_text("echo hello") == ()


def test_the_parser_records_at_most_eight_names_too() -> None:
    line = "; ".join(f"echo GIT_TR''ACE{n}" for n in range(40))
    result = bash.parse_bash(line)
    assert 0 < len([u for u in result.unshown if u.startswith("env-named")]) <= 8


def test_a_long_line_of_names_keeps_its_deny(monkeypatch: pytest.MonkeyPatch) -> None:
    # revision 52: 2000 commands times 20,000 names ran into the time budget, deny became gray
    line = "pwd; " * 2000 + "cat ~/.ssh/id_rsa # " + " ".join(f"GIT_TRACE{n}" for n in range(20000))
    acts = _actions(line)
    assert all(len(a.unshown) <= 16 for a in acts)
    judge = checks.Judge(default_policy_text())
    # Since spec revision 68 a line this long (about 300 KB) is denied by the 32 KiB cap before it
    # is normalized; with the cap lifted the deny has to come from the rule, as it did
    capped = judge.verdict("posix", "Bash", {"command": line})
    assert (capped.decision, capped.rule_ids) == ("deny", ("command-too-large",))
    monkeypatch.setattr(pipeline, "MAX_COMMAND_BYTES", 1 << 30)
    verdict = judge.verdict("posix", "Bash", {"command": line})
    assert verdict.decision == "deny"
    assert "command-too-large" not in verdict.rule_ids


# ------------------------------------------------- R52-10: +=, npm --no-, rustc +DIR


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("TZ=. TZ+=./x ls -l", "TZ"),
        ("TZ+=x ls -l", "TZ"),
        ("LANG+=C ls", "LANG"),
        ("time TZ+=./x ls -l", "TZ"),
    ],
)
def test_an_appending_prefix_is_gray(line: str, name: str) -> None:
    # bash joins the values; the harmless list saw ``.`` and ``./x`` one at a time... and allowed
    assert f"env-append:{name}" in _gray(line)
    assert "allow" not in _default(line)


@pytest.mark.parametrize("line", ["TZ=UTC ls -l", "count+=1; ls", "X+=1", "export PATH+=:/x; ls"])
def test_other_assignments_are_no_appending_prefix(line: str) -> None:
    assert not any(g.startswith("env-append") for g in _gray(line)), _gray(line)


def test_npm_no_names_are_compared_without_the_no() -> None:
    written = programs._written_options(_words("--no-script-shell", "./x.cmd"), nopt=True)
    assert "--script-shell" in written
    assert "--no-script-shell" in written
    rule = _allow(["npm"], ["run"])
    assert _rule_allows(rule, "npm run lint")
    assert _rule_allows(rule, "npm run lint --no-color")
    assert not _rule_allows(rule, "npm run lint --no-script-shell ./x.cmd")
    assert "redirecting-option:--script-shell" in _gray("npm run lint --no-script-shell ./x.cmd")


@pytest.mark.parametrize(
    "line",
    [
        "rustc +/tmp/tc --version",
        "rustfmt +C:/tc src/main.rs",
        "rustdoc +../tc src/lib.rs",
        "clippy-driver '+tc\\x' --version",
        "cargo +/tmp/tc metadata",
    ],
)
def test_a_rustup_proxy_with_a_toolchain_directory(line: str) -> None:
    assert "toolchain-path" in _gray(line), _gray(line)
    assert any("exec" in a.risk_tags for a in _actions(line))


@pytest.mark.parametrize("line", ["rustc +nightly --version", "rustfmt src/main.rs", "gcc +/x"])
def test_no_toolchain_directory(line: str) -> None:
    assert "toolchain-path" not in _gray(line)


# ------------------------------------------------- R52-11: doctor runs the file it found


def test_command_line_of_an_ordinary_program_is_the_argument_list() -> None:
    env: dict[str, str] = {}
    assert doctor._command_line("/usr/bin/git", ["--version"], env) == ["/usr/bin/git", "--version"]
    assert env == {}


@pytest.mark.skipif(sys.platform != "win32", reason="cmd's reading of a command line")
def test_command_line_of_a_batch_file_passes_the_path_in_a_variable() -> None:
    env: dict[str, str] = {}
    exe = "C:\\x;y\\tools&bin\\%OS%\\claude.CMD"
    line = doctor._command_line(exe, ["--version"], env)
    assert isinstance(line, str)
    assert env == {doctor._BATCH_EXE_ENV: exe}
    assert exe not in line  # cmd never reads the path as its own syntax
    assert line.endswith(f' /d /v:off /s /c ""%{doctor._BATCH_EXE_ENV}%" --version"')
    assert line.lower().startswith('"')
    assert "\\system32\\cmd.exe" in line.lower()
    assert isinstance(doctor._command_line("C:/x;y/git.BAT", ["--version"], {}), str)
    with pytest.raises(OSError, match="cmd would not read"):
        doctor._command_line(exe, ["a&b"], {})
    assert doctor._command_line("C:\\x\\git.exe", ["--version"], {}) == [
        "C:\\x\\git.exe",
        "--version",
    ]


@pytest.mark.skipif(sys.platform != "win32", reason="cmd's reading of a command line")
@pytest.mark.parametrize("char", ["&", ",", "=", "^", "(", ")", ";", " ", "%OS%", "!", "%", "'"])
def test_doctor_runs_the_batch_file_it_found(tmp_path: Path, char: str) -> None:
    # revision 52: the unquoted path was split at the character and <root>\tools.cmd ran, whose
    # version doctor reported; with quotes alone cmd still expands %OS% (both measured)
    root = tmp_path / "r"
    found = root / f"tools{char}bin"
    found.mkdir(parents=True)
    marker = root / "SIBLING-RAN"
    (found / "claude.cmd").write_text("@echo 9.9.9 (real)\r\n", encoding="ascii")
    planted = f'@echo ran> "{marker}"\r\n@echo 6.6.6 (sibling)\r\n'
    for sibling in ("tools.cmd", "tools.bat", "toolsWindows_NTbin.cmd"):
        (root / sibling).write_text(planted, encoding="mbcs")
    expanded = root / "toolsWindows_NTbin"
    expanded.mkdir()
    (expanded / "claude.cmd").write_text(planted, encoding="mbcs")
    assert doctor._run_version(str(found / "claude.cmd")) == "9.9.9 (real)"
    assert not marker.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="cmd's reading of a command line")
def test_run_git_runs_a_batch_git_the_same_way(tmp_path: Path) -> None:
    found = tmp_path / "git;bin"
    found.mkdir()
    (found / "git.cmd").write_text("@echo git version 9.9.9 %1\r\n", encoding="ascii")
    (tmp_path / "git.cmd").write_text("@echo sibling\r\n", encoding="ascii")
    code, out = doctor._run_git(
        str(found / "git.cmd"), ["--version"], str(tmp_path), dict(os.environ)
    )
    assert (code, out.strip()) == (0, "git version 9.9.9 --version")


def test_run_version_hands_an_ordinary_program_over_as_a_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[Any] = []

    def fake_run(argv: Any, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"1.2.3\n", b"")

    monkeypatch.setattr("boundkeep.doctor.subprocess.run", fake_run)
    assert doctor._run_version("claude") == "1.2.3"
    assert seen == [["claude", "--version"]]


# ------------------------------------------------- R52-12: git's harmless list, wording


def test_git_no_lazy_fetch_is_no_longer_harmless() -> None:
    # measured: with it set to 0, git fetch ran the uploadpack program a partial clone names
    assert "git-env-unlisted:GIT_NO_LAZY_FETCH" in _gray("GIT_NO_LAZY_FETCH=0 git status")
    assert not programs.plain_env("git", "GIT_NO_LAZY_FETCH", "0")
    assert programs.plain_env("git", "GIT_FLUSH", "1")
    assert not _rule_allows(_allow(["git"]), "GIT_NO_LAZY_FETCH=0 git fetch ../partial")
    assert _rule_allows(_allow(["git"]), "GIT_FLUSH=1 git status")
