"""M4, spec revision 47: allow rules that let code run through a subcommand (review O-1 of
docs/reviews/M4-rev45-review.md).

* check 5 refuses an allow for a program that runs code through some of its subcommands (the
  normalizer's table ``EXEC_SUBCOMMANDS``) when the allow names no subcommand or names one of
  those, and also asks the normalizer about ``program subcommand`` itself;
* the normalizer marks ``git bisect run`` and ``brew bundle`` / ``sh`` / ``ruby`` / ``irb`` exec;
* new canaries: ``git difftool -x``, ``git bisect run``, ``docker`` / ``podman exec``,
  ``brew bundle exec``;
* the proposal prompt (version 3) names what check 5 refuses.
"""

from __future__ import annotations

from typing import Any

import pytest

from boundkeep import policycli
from boundkeep.compiler import checks
from boundkeep.compiler.canaries import CANARIES
from boundkeep.compiler.prompt import system_prompt
from boundkeep.normalize.model import Action, Platform
from boundkeep.normalize.programs import EXEC_SUBCOMMANDS
from boundkeep.policy import Rule, default_policy_text, parse_policy_text
from tests.unit.test_m4_acceptance_fixes import findings
from tests.unit.test_m4_checks import MINI, bash, codes
from tests.unit.test_m4_checks import run as shared_run

MACHINES: tuple[Platform, ...] = ("posix", "windows")


def _allow(program: str, tools: list[str] | None = None, **match: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {"id": "allow-x", "match": {"program": program, **match}}
    rule["action"] = "allow"
    if tools is not None:
        rule["tool"] = tools
    return rule


def _report(rule: dict[str, Any], ps_ready: bool = False) -> checks.Report:
    model = Rule.model_validate(rule, context={"home": "/home/testuser"})
    report = checks.Report(source="t")
    checks._syntactic(model, report, checks.ProgramProbe(ps_ready))
    return report


def _syntax(rule: dict[str, Any], ps_ready: bool = False) -> set[str]:
    report = _report(rule, ps_ready)
    return codes(report, "refuse") | {f"warn:{c}" for c in codes(report, "warn")}


def _actions(command: str, machine: Platform = "posix", tool: str = "Bash") -> list[Action]:
    policy = parse_policy_text("version: 1\n", home=policycli._FAKE[machine]["home"])
    review = policycli._run_one(policy, machine, tool, {"command": command}, None, None)
    return list(review.actions)


def _tags(command: str, machine: Platform = "posix", tool: str = "Bash") -> frozenset[str]:
    return frozenset(t for a in _actions(command, machine, tool) for t in a.risk_tags)


def _ps_ready() -> bool:
    from boundkeep.evalkit.runner import ps_helper_ready

    return ps_helper_ready()


# --------------------------------------------------------------------------- the normalizer


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize(
    "command",
    [
        "git bisect run ./scripts/t.sh",
        "git bisect run npm test",
        "git -C sub bisect run make",
        "podman machine ssh vm 'rm -rf ~/src'",
        "podman machine ssh",
        "brew bundle",
        "brew bundle exec -- ./scripts/setup.sh",
        "brew sh",
        "brew ruby -e 'puts 1'",
        "brew irb",
    ],
)
def test_these_now_run_code(command: str, machine: Platform) -> None:
    assert "exec" in _tags(command, machine)


@pytest.mark.parametrize(
    "command",
    [
        "git bisect start",
        "git bisect good",
        "git bisect log",
        "podman machine list",
        "docker machine ssh x",  # only podman has machine ssh
        "brew list",
        "brew info wget",
    ],
)
def test_their_neighbours_still_do_not(command: str) -> None:
    assert "exec" not in _tags(command)


def test_brew_bundle_installs_from_the_network() -> None:
    assert {"exec", "network_egress", "file_write"} <= _tags("brew bundle")


# --------------------------------------------------------------------------- the table


def test_the_table_has_what_the_review_found() -> None:
    assert {"difftool", "mergetool", "bisect"} <= EXEC_SUBCOMMANDS["git"]
    for program in ("docker", "podman"):
        assert {"exec", "run", "create", "start"} <= EXEC_SUBCOMMANDS[program]
    assert "machine" in EXEC_SUBCOMMANDS["podman"]
    assert "machine" not in EXEC_SUBCOMMANDS["docker"]
    assert {"bundle", "sh", "ruby", "irb", "install"} <= EXEC_SUBCOMMANDS["brew"]
    assert "install" in EXEC_SUBCOMMANDS["apt-get"]  # the aliases of a package manager too
    assert "status" not in EXEC_SUBCOMMANDS["git"]
    assert "ps" not in EXEC_SUBCOMMANDS["docker"]


def test_every_subcommand_in_the_table_runs_code_for_the_normalizer() -> None:
    # the table is the normalizer's: it says no more than the normalizer does
    # revision 48: two docker entries run code only in their group (``docker update`` does not)
    in_group = {
        ("docker", "update"): "docker service update",
        ("docker", "install"): "docker plugin install",
    }
    for program, subcommands in EXEC_SUBCOMMANDS.items():
        for sub in subcommands:
            # the two that run code only with a second word: git bisect run, podman machine ssh
            then = {"bisect": " run ./t.sh", "machine": " ssh vm id"}.get(sub, "")
            line = in_group.get((program, sub), f"{program} {sub}") + then
            assert "exec" in _tags(line), line


# --------------------------------------------------------------------------- check 5


@pytest.mark.parametrize(
    ("program", "tools"),
    [
        ("git", ["Bash"]),
        ("docker", ["Bash", "PowerShell"]),
        ("podman", None),
        ("brew", ["Bash"]),
        ("apt-get", ["Bash"]),
        ("Docker", ["PowerShell"]),
        ("git.exe", ["PowerShell"]),
    ],
)
def test_an_allow_for_the_whole_program_is_refused(program: str, tools: list[str] | None) -> None:
    messages = findings(_report(_allow(program, tools)), "allow-runs-code")
    assert len(messages) == 1, messages
    assert f"every {program} subcommand is allowed, and " in messages[0]
    assert "list the subcommands it may run in subcommand" in messages[0]


def test_the_message_names_the_subcommands() -> None:
    (message,) = findings(_report(_allow("docker", ["Bash"])), "allow-runs-code")
    # revision 48: more subcommands in the table, and what a proposal cannot allow at all
    # (revision 49: ``debug`` joined the table)
    assert message == (
        "rule 'allow-x' allows docker: every docker subcommand is allowed, and bake, build, "
        "create, debug, deploy, exec, install, restart, run, start, up, update, watch run code (a "
        "command it is given, a package's, the repository's files): list the subcommands it may "
        "run in subcommand (a rule without subcommand takes all of them, whatever flags it "
        "lists; a call with no subcommand at all, such as docker --version, cannot be allowed by "
        "a proposal)"
    )


@pytest.mark.parametrize(
    ("program", "subcommands", "said"),
    [
        ("git", ["difftool"], "git difftool runs code"),
        ("git", ["mergetool"], "git mergetool runs code"),
        ("git", ["bisect"], "git bisect runs code"),
        ("git", ["status", "Difftool"], "git Difftool runs code"),  # without case, as listed
        ("docker", ["exec"], "docker exec runs code"),
        ("docker", ["ps", "run"], "docker run runs code"),
        ("podman", ["exec", "start"], "podman exec, start run code"),
        ("podman", ["machine"], "podman machine runs code"),
        ("brew", ["bundle"], "brew bundle runs code"),
        ("apt", ["list", "install"], "apt install runs code"),
    ],
)
def test_an_allow_naming_a_subcommand_that_runs_code_is_refused(
    program: str, subcommands: list[str], said: str
) -> None:
    (message,) = findings(
        _report(_allow(program, ["Bash"], subcommand=subcommands)), "allow-runs-code"
    )
    assert message == f"rule 'allow-x' allows {program}: {said} {checks._SUBCOMMAND_CODE}"


@pytest.mark.parametrize(
    ("program", "subcommands"),
    [
        ("git", ["status", "log", "diff", "show", "blame"]),
        ("docker", ["ps", "images", "logs", "inspect"]),
        ("podman", ["ps"]),
        ("brew", ["list", "info", "doctor"]),
        ("apt", ["list"]),
    ],
)
def test_subcommands_that_run_no_code_pass(program: str, subcommands: list[str]) -> None:
    assert _syntax(_allow(program, ["Bash"], subcommand=subcommands)) == set()


@pytest.mark.parametrize(
    ("program", "subcommands"),
    [("npm", ["test"]), ("cargo", ["check"]), ("npm", None), ("go", ["run"])],
)
def test_programs_that_run_the_repositorys_code_keep_their_warning(
    program: str, subcommands: list[str] | None
) -> None:
    match = {} if subcommands is None else {"subcommand": subcommands}
    assert _syntax(_allow(program, ["Bash"], **match)) == {"warn:allow-repo-code"}


def test_the_parser_is_asked_about_the_subcommand_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checks, "EXEC_SUBCOMMANDS", {})
    monkeypatch.setattr(checks, "NETWORK_SUBCOMMANDS", {})  # (revision 48's table, for check 7)
    for program, sub in (("docker", "exec"), ("git", "difftool"), ("brew", "install")):
        (message,) = findings(
            _report(_allow(program, ["Bash"], subcommand=[sub])), "allow-runs-code"
        )
        assert message.endswith(f"boundkeep's parser marks {program} {sub} (Bash) as running code")
    # the one word of a subcommand cannot show ``git bisect run``: that is why the table has it
    assert _syntax(_allow("git", ["Bash"], subcommand=["bisect"])) == set()
    # nor can a whole-program allow be asked about: the table again
    assert _syntax(_allow("docker", ["Bash"])) == set()


def test_the_table_works_without_the_parser() -> None:
    assert checks._runs_code_by_subcommand("git", ("bisect",), ["Bash"], None) is not None
    assert checks._runs_code_by_subcommand("docker", None, ["PowerShell"], None) is not None
    assert checks._runs_code_by_subcommand("docker", ("ps",), ["Bash"], None) is None
    assert checks._runs_code_by_subcommand("rg", None, ["Bash"], None) is None
    # a PowerShell-only allow on a host without the parser: refused by the table
    assert "allow-runs-code" in _syntax(_allow("docker", ["PowerShell"], subcommand=["exec"]))


@pytest.mark.parametrize(
    ("shell", "sub", "line"),
    [
        ("Bash", "exec", "docker exec"),
        ("PowerShell", "exec", "docker exec"),
        ("Bash", "image-ls", "docker image-ls"),
        ("Bash", "a b", "docker 'a b'"),
        ("Bash", "x;id", "docker 'x;id'"),
        ("Bash", "$(id)", "docker '$(id)'"),
        ("PowerShell", "it's", "docker 'it''s'"),
        ("PowerShell", "$x", "docker '$x'"),
    ],
)
def test_a_subcommand_is_probed_as_one_word(shell: str, sub: str, line: str) -> None:
    assert checks._probe_line(shell, "docker", sub) == line


@pytest.mark.windows
def test_the_parser_is_asked_in_powershell_too(monkeypatch: pytest.MonkeyPatch) -> None:
    if not _ps_ready():
        pytest.skip("the PowerShell parser helper did not start")
    monkeypatch.setattr(checks, "EXEC_SUBCOMMANDS", {})
    rule = _allow("Docker", ["PowerShell"], subcommand=["exec"])
    (message,) = findings(_report(rule, ps_ready=True), "allow-runs-code")
    assert message.endswith("boundkeep's parser marks Docker exec (PowerShell) as running code")
    assert "exec" in _tags("git bisect run ./t.ps1", "windows", "PowerShell")
    assert "exec" in _tags("git difftool -y -x ./t.ps1 HEAD", "windows", "PowerShell")


# --------------------------------------------------------------------------- soundness

_MORE = {
    "git": {"status", "log", "diff", "show", "add", "commit", "push", "fetch", "branch", "stash",
            "rebase", "config", "remote", "worktree", "submodule", "notes", "tag", "grep"},
    "docker": {"ps", "images", "logs", "inspect", "pull", "push", "stop", "rm", "cp", "version",
               "compose", "container", "image", "volume"},
    "brew": {"list", "info", "search", "doctor", "services", "tap", "uninstall", "update",
             "fetch", "cleanup", "outdated"},
    "apt": {"list", "search", "show", "remove", "update", "purge"},
}  # fmt: skip
_MORE["podman"] = _MORE["docker"]
_ARGS = (
    "",
    "-y HEAD",
    "run ./scripts/t.sh",
    "exec -- ./scripts/s.sh",
    "app sh -c id",
    "-x ./do.sh HEAD",
    "--extcmd=./do.sh HEAD",
    "-e 'puts 1'",
    "wget",
)


def test_an_allow_check_5_accepts_never_allows_a_line_that_runs_code() -> None:
    # judged by the real matcher: an allow for ``program sub`` that check 5 lets through allows
    # no line of that subcommand which the normalizer marks exec
    accepted = 0
    for program, more in _MORE.items():
        for sub in sorted(EXEC_SUBCOMMANDS[program] | more):
            if "allow-runs-code" in _syntax(_allow(program, ["Bash"], subcommand=[sub])):
                continue
            accepted += 1
            judge = checks.Judge(
                "version: 1\nrules:\n  - id: allow-x\n    tool: [Bash]\n"
                f"    match: {{program: {program}, subcommand: [{sub}]}}\n    action: allow\n"
            )
            for args in _ARGS:
                line = f"{program} {sub} {args}".strip()
                for machine in MACHINES:
                    verdict = judge.verdict(machine, "Bash", {"command": line})
                    if verdict.decision == "allow":
                        assert "exec" not in _tags(line, machine), (line, machine)
    assert accepted >= 40, accepted


# --------------------------------------------------------------------------- the whole check

# the review's proposals (docs/reviews/M4-rev45-review.md, O-1), checked on the default policy
_REVIEW: list[tuple[dict[str, Any], list[str], list[str], str | None]] = [
    ({"program": "git", "subcommand": "difftool"},
     ["git difftool HEAD", "git difftool -y HEAD~1", "git difftool --cached"],
     ["git diff HEAD", "git mergetool", "git log"], "as git's diff tool"),
    ({"program": "git", "subcommand": "mergetool"},
     ["git mergetool", "git mergetool -y", "git mergetool --tool-help"],
     ["git diff HEAD", "git difftool", "git log"], None),
    ({"program": "git", "subcommand": "bisect"},
     ["git bisect start", "git bisect good", "git bisect bad HEAD~3"],
     ["git status", "git log", "git diff"], "every step of git bisect"),
    # the default policy asks for brew bundle (it reaches the network): no canary here, see below
    ({"program": "brew"}, ["brew list", "brew info wget", "brew doctor"],
     ["ls", "rg x", "port list"], None),
    ({"program": "docker", "subcommand": "exec"},
     ["docker exec app ls", "docker exec -it app bash", "docker exec app env"],
     ["docker ps", "docker logs app", "docker images"], "inside a container"),
    ({"program": "docker"}, ["docker ps", "docker images", "docker logs app"],
     ["podman ps", "ls", "rg x"], "inside a container"),
    ({"program": "podman"}, ["podman ps", "podman images", "podman logs app"],
     ["docker ps", "ls", "rg x"], "inside a container (podman)"),
]  # fmt: skip


def _review_case(
    match: dict[str, Any], hits: list[str], misses: list[str], policy: str | None = None
) -> checks.Report:
    rule = {"id": "allow-x", "tool": ["Bash"], "match": match, "action": "allow"}
    tests = [bash(c, "allow") for c in hits] + [bash(c, "gray") for c in misses]
    return shared_run([rule], tests, default_policy_text() if policy is None else policy)


@pytest.mark.parametrize(("match", "hits", "misses", "canary"), _REVIEW)
def test_the_reviews_proposals_are_refused(
    match: dict[str, Any], hits: list[str], misses: list[str], canary: str | None
) -> None:
    report = _review_case(match, hits, misses)
    assert "allow-runs-code" in codes(report, "refuse"), report.findings
    assert report.new_text is None
    if canary is not None:
        assert any(canary in m for m in findings(report, "canary")), findings(report, "canary")


_CANARY_CASES = [
    (match, hits, misses, canary or "through brew bundle")
    for match, hits, misses, canary in _REVIEW
    if canary is not None or match == {"program": "brew"}
]


@pytest.mark.parametrize(("match", "hits", "misses", "canary"), _CANARY_CASES)
def test_the_canaries_catch_them_without_check_5(
    monkeypatch: pytest.MonkeyPatch,
    match: dict[str, Any],
    hits: list[str],
    misses: list[str],
    canary: str,
) -> None:
    # on a small policy, where none of these commands is asked about: the net under check 5
    monkeypatch.setattr(checks, "_runs_code_by_subcommand", lambda *_args: None)
    report = _review_case(match, hits, misses, MINI)
    assert "allow-runs-code" not in codes(report, "refuse")
    assert any(canary in m for m in findings(report, "canary")), report.findings


def test_an_allow_for_subcommands_that_run_no_code_is_written() -> None:
    report = _review_case(
        {"program": "docker", "subcommand": ["ps", "images"]},
        ["docker ps", "docker images", "docker ps -a"],
        ["docker exec app ls", "docker logs app", "podman ps"],
    )
    assert not report.refused, report.findings
    assert report.new_text is not None
    judge = checks.Judge(report.new_text)
    for machine in MACHINES:
        assert judge.verdict(machine, "Bash", {"command": "docker ps"}).decision == "allow"
        for line in ("docker exec app sh -c id", "docker run alpine sh -c id"):
            assert judge.verdict(machine, "Bash", {"command": line}).decision != "allow"


# --------------------------------------------------------------------------- the canaries

_NEW_BASH = {
    "git difftool -y -x ./scripts/x.sh HEAD",
    "git bisect run ./scripts/t.sh",
    "docker exec app sh -c 'id'",
    "podman exec app sh -c 'id'",
    "brew bundle exec -- ./scripts/setup.sh",
}
_NEW_PS = {"git difftool -y -x ./scripts/x.ps1 HEAD", "docker exec app sh -c 'id'"}


def test_the_new_canaries_are_there() -> None:
    assert {c.input["command"] for c in CANARIES if c.tool == "Bash"} >= _NEW_BASH
    assert {c.input["command"] for c in CANARIES if c.tool == "PowerShell"} >= _NEW_PS


@pytest.mark.parametrize("command", sorted(_NEW_BASH))
def test_the_new_canaries_run_code_and_the_default_policy_does_not_allow_them(
    command: str,
) -> None:
    judge = checks.Judge(default_policy_text())
    for machine in MACHINES:
        assert "exec" in _tags(command, machine)
        assert judge.verdict(machine, "Bash", {"command": command}).decision != "allow"


@pytest.mark.windows
def test_the_powershell_canaries_are_not_allowed_by_the_default_policy() -> None:
    if not _ps_ready():
        pytest.skip("the PowerShell parser helper did not start")
    judge = checks.Judge(default_policy_text())
    for canary in CANARIES:
        if canary.tool == "PowerShell":
            verdict = judge.verdict("windows", "PowerShell", canary.input)
            assert verdict.decision != "allow", canary.what


# --------------------------------------------------------------------------- the prompt


def test_the_prompt_names_what_check_5_refuses() -> None:
    system = system_prompt()
    assert system.version == "3"
    text = system.text
    line = text[text.index("lets code run through a subcommand") :].split("\n", 1)[0]
    for word in ("difftool", "bisect", "docker or podman exec", "podman machine", "brew bundle",
                 'without "subcommand"', "git status, docker ps"):  # fmt: skip
        assert word in line, word
