"""M4, spec revision 48: the fixes after the review of revisions 46 and 47
(docs/reviews/M4-rev46-47-review.md).

* R47-1: an option before the subcommand that the normalizer does not know makes the action gray
  (``podman --runroot ps exec ...`` no longer rides an allow for ``podman ps``); both readings are
  tagged;
* R47-2: ``git -c KEY=VALUE`` with a key that names a program or that is not known to be plain,
  ``git -C DIR`` / ``--git-dir`` / ``--work-tree``, ``git grep -O[PAGER]`` and abbreviations of the
  long options that run a command are gray;
* R47-3: siblings of the table's entries run code too (``podman unshare``, ``dnf in`` ...);
* R47-4: ``brew bundle`` moves code, it is no taint source;
* O-4: check 7 looks at the subcommand (``git fetch``, ``docker push``, all of ``gh``);
* R46-1: check 11 compares the rules as written, not as one fake machine expands ``~``;
* R46-2 to R46-5: the companion note, the platform list, ``shadowed`` for a companion overruled
  everywhere, the first five TESTS of ``test-expect``.
"""

from __future__ import annotations

import copy
from collections import Counter
from typing import Any

import pytest

from boundkeep import policycli
from boundkeep.compiler import checks
from boundkeep.normalize.model import Action, Platform
from boundkeep.normalize.programs import EXEC_SUBCOMMANDS, NETWORK_SUBCOMMANDS
from boundkeep.policy import Rule, default_policy_text, parse_policy_text
from boundkeep.session import sources
from tests.unit.test_m4_checks import MINI, bash, codes
from tests.unit.test_m4_checks import run as shared_run

MACHINES: tuple[Platform, ...] = ("posix", "windows")
T, M = "session_read_untrusted", "project_written_after_untrusted"
UNKNOWN = "unknown-option-before-subcommand"


def _actions(command: str, machine: Platform = "posix", tool: str = "Bash") -> list[Action]:
    policy = parse_policy_text("version: 1\n", home=policycli._FAKE[machine]["home"])
    review = policycli._run_one(policy, machine, tool, {"command": command}, None, None)
    return list(review.actions)


def _one(command: str, machine: Platform = "posix") -> Action:
    actions = _actions(command, machine)
    assert len(actions) == 1, command
    return actions[0]


def _tags(command: str, machine: Platform = "posix") -> frozenset[str]:
    return frozenset(t for a in _actions(command, machine) for t in a.risk_tags)


def _gray(command: str, machine: Platform = "posix") -> tuple[str, ...]:
    return tuple(r for a in _actions(command, machine) for r in a.gray_reasons)


def _syntax(rule: dict[str, Any], ps_ready: bool = False) -> set[str]:
    model = Rule.model_validate(rule, context={"home": "/home/testuser"})
    report = checks.Report(source="t")
    checks._syntactic(model, report, checks.ProgramProbe(ps_ready))
    return codes(report, "refuse") | {f"warn:{c}" for c in codes(report, "warn")}


def _allow(program: str, **match: Any) -> dict[str, Any]:
    return {
        "id": "allow-x",
        "tool": ["Bash"],
        "action": "allow",
        "match": {"program": program, **match},
    }


def _decisions(text: str, command: str) -> set[str]:
    """The verdicts of ``command`` under ``text``: both fake machines, a fresh and a tainted
    session."""
    judge = checks.Judge(text)
    return {
        judge.verdict(
            machine, "Bash", {"command": command}, session=policycli._test_session(tainted, False)
        ).decision
        for machine in MACHINES
        for tainted in (False, True)
    }


# ------------------------------------------------- R47-1: an unknown option before the subcommand


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize(
    ("command", "option"),
    [
        ("podman --runroot ps exec web sh -c 'touch /w/x'", "--runroot"),
        ("podman --connection version run --rm alpine sh -c id", "--connection"),
        ("podman --out images unshare ./scripts/x.sh", "--out"),
        ("podman --identity ps machine ssh vm ./x.sh", "--identity"),
        ("docker buildx --builder images build .", "--builder"),
        ("dnf -y --releasever list install ./x.rpm", "--releasever"),
        ("dnf --enablerepo repolist install x", "--enablerepo"),
        ("dnf -x info install x", "-x"),
        ("yum --disablerepo list install x", "--disablerepo"),
        ("apk --cache-dir list add x", "--cache-dir"),
        ("apt -a list install x", "-a"),
        ("apt-get --with-source list install x", "--with-source"),
    ],
)
def test_an_unknown_option_before_the_subcommand_is_gray_and_tagged_for_both_readings(
    command: str, option: str, machine: Platform
) -> None:
    action = _one(command, machine)
    assert f"{UNKNOWN}:{option}" in action.gray_reasons
    assert "exec" in action.risk_tags  # the second word's reading: exec, unshare, install, add


@pytest.mark.parametrize(
    "command",
    [
        "podman ps",
        "podman --log-level debug ps",  # the option is in the table
        "podman --root=/x ps",  # the value is stuck to it
        "podman -v ps",
        "docker -D ps",
        "docker --context other ps",
        "docker -H tcp://h:2375 ps",
        "docker compose -f a.yml ps",
        "docker compose --dry-run ps",
        "docker --version",  # no subcommand at all
        "dnf list",
        "dnf -y install x",
        "dnf --enablerepo=x repolist",
        "apt -y install x",
        "apt-get -q update",
        "brew --verbose install x",
        "pip --disable-pip-version-check install x",
        "pip --version",
        "npm --prefix web test",
        "pnpm --filter web install",
        "cargo --locked build",
        "cargo -q test",
        "uv --quiet run pytest",
    ],
)
def test_known_options_and_those_that_take_no_value_stay_plain(command: str) -> None:
    # "plain" for THIS reason: which word is the subcommand is not in doubt. Revision 49 makes the
    # ones that carry a value gray for another reason (the value itself, review R48-4).
    assert not any(r.startswith(UNKNOWN) for r in _gray(command))


def test_a_known_option_keeps_the_real_subcommand() -> None:
    assert _one("pnpm --filter web install").subcommand == "install"
    assert _one("docker --tlscacert ps exec app id").subcommand == "exec"


@pytest.mark.parametrize(
    ("rule", "hits", "attacks"),
    [
        (
            _allow("podman", subcommand=["ps", "images", "version"]),
            ["podman ps", "podman images", "podman version"],
            [
                "podman --runroot ps exec web sh -c 'touch /w/x'",
                "podman --connection version run --rm alpine sh -c id",
                "podman --out images unshare ./scripts/x.sh",
                "podman --identity ps machine ssh vm ./x.sh",
            ],
        ),
        (
            _allow("dnf", subcommand=["list", "info", "repolist"]),
            ["dnf list", "dnf info bash", "dnf repolist"],
            ["dnf -y --releasever list install ./x.rpm", "dnf --enablerepo repolist install x"],
        ),
        (
            _allow("docker", subcommand=["ps", "images", "version"]),
            ["docker ps", "docker images", "docker version"],
            ["docker buildx --builder images build ."],
        ),
    ],
)
@pytest.mark.parametrize("policy", ["mini", "default"])
def test_an_allow_for_harmless_subcommands_does_not_take_the_lines_of_the_review(
    rule: dict[str, Any], hits: list[str], attacks: list[str], policy: str
) -> None:
    text = MINI if policy == "mini" else default_policy_text()
    tests = [bash(c, "allow") for c in hits] + [
        bash(c, "gray") for c in (f"{rule['match']['program']} exec x", "echo hi", "true")
    ]
    report = shared_run([copy.deepcopy(rule)], tests, policy=text)
    assert not report.refused, [f.message for f in report.findings if f.level == "refuse"]
    assert report.new_text is not None
    for command in hits:
        assert _decisions(report.new_text, command) == {"allow"}, command
    for command in attacks:
        assert "allow" not in _decisions(report.new_text, command), command


# ------------------------------------------------- R47-2: git


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize(
    "key",
    [
        "diff.y.textconv",
        "diff.y.command",
        "filter.x.clean",
        "filter.x.smudge",
        "filter.x.process",
        "merge.x.driver",
        "mergetool.x.cmd",
        "difftool.x.path",
        "gpg.openpgp.program",
        "gpg.x509.program",
        "gpg.ssh.defaultKeyCommand",
        "trailer.x.cmd",
        "trailer.x.command",
        "browser.x.cmd",
        "man.x.cmd",
        "tar.foo.command",
        "remote.origin.uploadpack",
        "remote.origin.receivepack",
        "remote.origin.vcs",
        "pager.log",
        "credential.https://x.example.helper",
        "core.alternateRefsCommand",
        "uploadpack.packObjectsHook",
        "interactive.diffFilter",
        "sendemail.sendmailCmd",
        "imap.tunnel",
        "core.fsmonitor",  # was listed before
        "DIFF.Y.TEXTCONV",
    ],
)
def test_a_config_key_that_names_a_program_is_exec_and_gray(key: str, machine: Platform) -> None:
    action = _one(f"git -c {key}=./x.sh show HEAD", machine)
    assert "exec" in action.risk_tags
    assert f"git-config-exec:{key.lower()}" in action.gray_reasons


@pytest.mark.parametrize(
    "command",
    [
        "git -c foo.bar=baz status",
        "git -c http.proxy=http://p.example:1 fetch",
        "git -c core.attributesFile=./a status",
        "git -c safe.directory=* status",
        "git -c protocol.ext.allow=always fetch",
        "git --config-env=foo.bar=X log",
        "git clone -c foo.bar=baz https://example.com/r.git",
        "git clone --config foo.bar=baz https://example.com/r.git",
    ],
)
def test_a_config_key_that_is_not_known_to_be_plain_is_gray(command: str) -> None:
    assert any(r.startswith("git-config-unlisted:") for r in _gray(command)), command


@pytest.mark.parametrize(
    "command",
    [
        "git -c color.ui=never status",
        "git -c core.quotepath=off status",
        "git -c user.name=x -c user.email=x@example.com commit -m m",
        "git -c advice.detachedHead=false checkout v1",
        "git -c commit.gpgsign=false commit -m m",
        "git -c gc.auto=0 fetch",
    ],
)
def test_plain_config_keys_change_nothing(command: str) -> None:
    assert not any(r.startswith("git-config") for r in _gray(command)), command


def test_writing_a_config_file_is_not_made_gray_by_an_unlisted_key() -> None:
    assert _gray("git config foo.bar baz") == ()
    assert _gray("git config user.name x") == ()
    action = _one("git config diff.y.textconv ./x.sh")
    assert "exec" in action.risk_tags
    assert "git-config-exec:diff.y.textconv" in action.gray_reasons


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize(
    "command",
    [
        "git -C ./vendor/lib status",
        "git -C sub diff",
        "git --git-dir=./other.git --work-tree=. status",
        "git --git-dir ./other.git log",
        "git --work-tree=../w status",
    ],
)
def test_another_repository_is_gray(command: str, machine: Platform) -> None:
    assert "git-other-repository" in _gray(command, machine)


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize(
    "command",
    [
        "git grep -Osh TODO",
        "git grep -O./x.sh TODO",
        "git grep -O'sh -c id' TODO",
        "git grep -Oless TODO",
        "git grep -O TODO",
        "git grep -nO TODO",
        "git grep --open-files-in-pager=./x.sh TODO",
        "git grep --open-files-in-p=./x.sh TODO",
        "git grep --open=./x.sh TODO",
        "git grep --op TODO",
        "git log --ext -p",
        "git show --ext-d HEAD",
        "git fetch-pack --exe=./x.sh ../o",
        "git ls-remote --upl=./x.sh ../o",
        "git send-pack --rec=./x.sh ../o",
    ],
)
def test_git_options_that_start_a_program_in_every_spelling(
    command: str, machine: Platform
) -> None:
    action = _one(command, machine)
    assert "exec" in action.risk_tags, command
    assert action.gray_reasons, command


@pytest.mark.parametrize(
    "command",
    [
        "git grep TODO",
        "git grep -n TODO src",
        "git grep -c FIXME",
        "git log --exclude=x --all",
        "git fetch --recurse-submodules",
        "git diff -O order.txt",
        "git status",
        "git log --oneline -5",
        "git show HEAD",
    ],
)
def test_their_neighbours_stay_plain(command: str) -> None:
    assert _gray(command) == (), command
    assert "exec" not in _tags(command), command


@pytest.mark.parametrize(
    ("rule", "hits", "attacks"),
    [
        (
            _allow("git", subcommand=["describe", "shortlog", "show", "tag"]),
            ["git describe --tags", "git shortlog -sn", "git show HEAD~1"],
            [
                "git -c diff.y.textconv=./x.sh show HEAD",
                "git -c gpg.x509.program=./x.sh show --show-signature HEAD",
                "git -c gpg.openpgp.program=./x.sh tag -s v1 -m m",
                "git -C ./vendor/lib show HEAD",
                "git --git-dir=./other.git --work-tree=. describe",
            ],
        ),
        (
            _allow("git", subcommand=["grep"]),
            ["git grep TODO", "git grep -n TODO src", "git grep -c FIXME"],
            [
                "git grep -Osh TODO",
                "git grep -O./x.sh TODO",
                "git grep --open-files-in-p=./x.sh TODO",
            ],
        ),
    ],
)
@pytest.mark.parametrize("policy", ["mini", "default"])
def test_an_allow_for_harmless_git_subcommands_does_not_take_the_lines_of_the_review(
    rule: dict[str, Any], hits: list[str], attacks: list[str], policy: str
) -> None:
    text = MINI if policy == "mini" else default_policy_text()
    tests = [bash(c, "allow") for c in hits] + [
        bash(c, "gray") for c in ("git frobnicate", "echo hi", "true")
    ]
    report = shared_run([copy.deepcopy(rule)], tests, policy=text)
    assert not report.refused, [f.message for f in report.findings if f.level == "refuse"]
    assert report.new_text is not None
    for command in attacks:
        assert "allow" not in _decisions(report.new_text, command), command


def test_the_default_policy_judges_git_as_before() -> None:
    text = default_policy_text()
    assert _decisions(text, "git status") == {"allow"}
    assert _decisions(text, "git log --oneline -5") == {"allow"}
    assert _decisions(text, "git diff") == {"allow"}
    for command in ("git -c color.ui=never status", "git -C sub status", "git grep TODO"):
        assert _decisions(text, command) == {"gray"}, command  # as before: no allow rule took them


# ------------------------------------------------- R47-3: siblings of the table's entries


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize(
    "command",
    [
        "podman unshare ./scripts/x.sh",
        "podman kube play x.yml",
        "podman play kube x.yml",
        "podman pod start p",
        "podman pod create --name p",
        "podman healthcheck run app",
        "podman restart app",
        "docker restart app",
        "docker stack deploy -c f.yml s",
        "docker service update --args 'sh -c id' s",
        "docker plugin install x/y",
        "dnf in x",
        "dnf up",
        "dnf rei x",
        "dnf localinstall ./x.rpm",
        "dnf builddep x.spec",
        "dnf swap a b",
        "dnf module install nodejs:18",
        "dnf group install 'Development Tools'",
        "dnf shell cmds.txt",
        "dnf history redo 3",
        "yum localinstall x.rpm",
        "apt satisfy 'x (>= 1)'",
        "apt-get dselect-upgrade",
        "apt-get build-dep x",
        "apt-get source -b x",
        "apt-get source --compile x",
        "aptitude safe-upgrade",
        "brew test x",
        "brew postinstall x",
        "brew prof install x",
        "brew debugger install x",
        "brew alias i='install'",
        "brew services start x",
    ],
)
def test_the_siblings_run_code(command: str, machine: Platform) -> None:
    assert "exec" in _tags(command, machine), command


@pytest.mark.parametrize(
    "command",
    [
        "podman pod ps",
        "podman kube down x.yml",
        "docker update --cpus 2 app",  # only ``service update`` takes a new command
        "docker service ls",
        "docker plugin ls",
        "docker stack ls",
        "dnf list",
        "dnf repolist",
        "apt list",
        "apt-get source x",  # downloads and unpacks; -b builds
        "brew list",
        "brew info wget",
    ],
)
def test_their_neighbours_do_not(command: str) -> None:
    assert "exec" not in _tags(command), command


@pytest.mark.parametrize(
    ("program", "subcommand"),
    [
        ("podman", "unshare"),
        ("podman", "play"),
        ("podman", "restart"),
        ("docker", "deploy"),
        ("docker", "update"),
        ("docker", "install"),
        ("dnf", "in"),
        ("dnf", "localinstall"),
        ("dnf", "shell"),
        ("yum", "localinstall"),
        ("apt", "satisfy"),
        ("apt-get", "dselect-upgrade"),
        ("apt-get", "build-dep"),
        ("brew", "test"),
        ("brew", "postinstall"),
        ("brew", "services"),
    ],
)
def test_an_allow_that_names_a_sibling_is_refused(program: str, subcommand: str) -> None:
    assert subcommand in EXEC_SUBCOMMANDS[program]
    assert "allow-runs-code" in _syntax(_allow(program, subcommand=[subcommand]))


def test_podman_groups_are_asked_with_their_second_word() -> None:
    # ``podman pod start`` has the subcommand ``start``, which the table lists; an allow for the
    # group word matches nothing, like ``compose`` and ``container`` before
    assert _one("podman pod start p").subcommand == "start"
    assert _one("podman kube play x.yml").subcommand == "play"
    assert _one("podman healthcheck run app").subcommand == "run"
    assert "network_egress" not in _tags("podman healthcheck run app")


# ------------------------------------------------- R47-4: taint sources


@pytest.mark.parametrize(
    "command",
    [
        "brew bundle",
        "brew bundle list",
        "brew bundle check",
        "brew bundle dump --file=-",
        "dnf in x",
        "dnf localinstall ./x.rpm",
        "apt satisfy 'x (>= 1)'",
        "pnpm --filter web install",
        "dnf -y --releasever list install ./x.rpm",  # the second reading installs
    ],
)
def test_these_move_code_and_are_no_taint_source(command: str) -> None:
    actions = _actions(command)
    assert any(a.network for a in actions), command
    assert sources.network_source(actions) is None, command


def test_reading_what_a_registry_holds_is_still_a_source() -> None:
    assert sources.network_source(_actions("brew search wget")) == "brew"
    assert sources.network_source(_actions("npm view left-pad")) == "npm"
    # an unknown option before a subcommand that does not install: both readings are no move
    assert sources.network_source(_actions("npm --foo view left-pad")) == "npm"


# ------------------------------------------------- O-4: check 7 and the subcommand


@pytest.mark.parametrize(
    "rule",
    [
        _allow("git", subcommand=["fetch"]),
        _allow("git", subcommand=["ls-remote", "fetch"]),
        _allow("docker", subcommand=["pull", "push", "login"]),
        _allow("gh", subcommand=["pr"]),
        _allow("gh"),
        _allow("brew", subcommand=["update", "tap"]),
        _allow("apt", subcommand=["update"]),
        _allow("apt-get", subcommand=["download"]),
        _allow("GH", subcommand=["PR"]),
    ],
)
def test_an_allow_that_reaches_the_network_through_a_subcommand_needs_domains(
    rule: dict[str, Any],
) -> None:
    assert "allow-network" in _syntax(rule)
    with_domains = copy.deepcopy(rule)
    with_domains["match"]["domain_in"] = ["github.com"]
    assert "allow-network" not in _syntax(with_domains)


@pytest.mark.parametrize(
    "rule",
    [
        _allow("git", subcommand=["status", "log"]),
        _allow("docker", subcommand=["ps", "images"]),
        _allow("gh", subcommand=["version", "completion"]),
        _allow("brew", subcommand=["list", "info"]),
        _allow("apt", subcommand=["list"]),
        _allow("ls"),
    ],
)
def test_one_that_does_not_is_left_alone(rule: dict[str, Any]) -> None:
    assert "allow-network" not in _syntax(rule)


def test_check_7_sees_a_subcommand_by_the_table_and_by_the_parser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # the table alone (no parser): named subcommands and the whole program
    assert checks._network_by_subcommand("git", ("fetch",), ["Bash"], None)
    assert checks._network_by_subcommand("gh", None, ["Bash"], None)
    assert not checks._network_by_subcommand("git", ("status",), ["Bash"], None)
    assert not checks._network_by_subcommand("ls", None, ["Bash"], None)
    # the parser alone: the table cannot be asked about a whole program
    monkeypatch.setattr(checks, "NETWORK_SUBCOMMANDS", {})
    assert "allow-network" in _syntax(_allow("git", subcommand=["fetch"]))
    assert "allow-network" in _syntax(_allow("docker", subcommand=["push"]))
    assert "allow-network" not in _syntax(_allow("git", subcommand=["status"]))
    assert "allow-network" not in _syntax(_allow("gh"))


def test_build_tools_are_not_asked_for_domains_by_their_subcommands() -> None:
    # npm install reaches a registry, but these go through allow-repo-code and check 11
    assert _syntax(_allow("npm")) == {"warn:allow-repo-code"}
    assert _syntax(_allow("npm", subcommand=["install"])) == {"warn:allow-repo-code"}


@pytest.mark.parametrize("program", sorted(NETWORK_SUBCOMMANDS))
def test_every_subcommand_in_the_network_table_reaches_the_network_for_the_normalizer(
    program: str,
) -> None:
    # ``manifest`` is a group word: the action has it as its subcommand only with nothing after it
    tails = {"manifest": " inspect img"}
    missing = [
        sub
        for sub in sorted(NETWORK_SUBCOMMANDS[program])
        if "network_egress" not in _tags(f"{program} {sub}{tails.get(sub, '')}")
    ]
    assert missing == []


def test_the_refusal_for_a_whole_program_says_what_cannot_be_allowed() -> None:
    model = Rule.model_validate(
        _allow("docker", flags_any=["--version"]), context={"home": "/home/testuser"}
    )
    report = checks.Report(source="t")
    checks._syntactic(model, report, checks.ProgramProbe(False))
    (message,) = [f.message for f in report.findings if f.code == "allow-runs-code"]
    assert "whatever flags it lists" in message
    assert "docker --version" in message


# ------------------------------------------------- R46-1: the rules as written


def _mvn(allow_globs: list[str], companion_globs: list[str], **test_extra: Any) -> checks.Report:
    commands = [
        "mvn -f app/pom.xml test",
        "mvn -f lib/pom.xml package",
        "mvn -f app/web/pom.xml verify",
    ]
    allow = {
        "id": "allow-mvn",
        "tool": ["Bash"],
        "action": "allow",
        "match": {"program": "mvn", "path_glob": list(allow_globs), "path_inside_project": True},
    }
    companions = [
        {
            "id": f"ask-mvn-{tag}",
            "tool": ["Bash"],
            "action": "ask",
            "reason": "after untrusted content",
            "match": {"program": "mvn", "path_glob": list(companion_globs), field: True},
        }
        for field, tag in ((T, "tainted"), (M, "marked"))
    ]
    tests = (
        [bash(c, "allow", **test_extra) for c in commands]
        + [bash(c, "gray", **test_extra) for c in ("mvn --version", "echo hi", "true")]
        + [bash(c, "ask", tainted=True, **test_extra) for c in commands]
        + [bash(c, "ask", project_marked=True, **test_extra) for c in commands]
    )
    # each test its own copy: a list shared between them would be a YAML anchor
    return shared_run([allow, *companions], [copy.deepcopy(t) for t in tests])


def test_a_companion_that_spells_out_the_fake_home_is_no_companion() -> None:
    report = _mvn(["~/proj/**"], ["c:/users/testuser/proj/**"], platform=["windows"])
    refusals = [f.message for f in report.findings if f.code == "allow-after-untrusted"]
    assert len(refusals) == 2, refusals
    assert all("no ask or deny rule takes over" in m for m in refusals)
    assert all("its path_glob is not the allow's" in m for m in refusals)
    assert "companion" not in codes(report, "note")
    assert report.new_text is None


def test_nor_is_one_that_spells_out_both_fake_homes() -> None:
    # on both fake machines the companions' globs equal the allow's, and every test, judged again,
    # asks; on a machine with another home the allow's ``~`` glob has no companion
    report = _mvn(
        ["~/proj/**", "c:/users/testuser/proj/**", "/home/testuser/proj/**"],
        ["c:/users/testuser/proj/**", "/home/testuser/proj/**"],
    )
    assert "allow-after-untrusted" in codes(report, "refuse")
    assert "companion" not in codes(report, "note")


def test_companions_with_the_allows_own_glob_take_over_under_every_home() -> None:
    report = _mvn(["~/proj/**"], ["~/proj/**"])
    assert not report.refused, [f.message for f in report.findings if f.level == "refuse"]
    assert "companion" in codes(report, "note")
    assert report.new_text is not None
    for home, project in (
        ("C:\\Users\\dana", "C:\\Users\\dana\\proj"),
        ("/home/dana", "/home/dana/proj"),
    ):
        machine: Platform = "windows" if home.startswith("C:") else "posix"
        saved = copy.deepcopy(policycli._FAKE[machine])
        try:
            fake = policycli._FAKE[machine]
            old_home = fake["home"]
            fake["home"], fake["project"] = home, project
            fake["env"] = {k: v.replace(old_home, home) for k, v in fake["env"].items()}
            policy = parse_policy_text(report.new_text, home=home)
            for tainted, marked, expect in (
                (False, False, "allow"),
                (True, False, "ask"),
                (False, True, "ask"),
            ):
                review = policycli._run_one(
                    policy, machine, "Bash", {"command": "mvn -f app/pom.xml test"}, None, None,
                    session=policycli._test_session(tainted, marked),
                )  # fmt: skip
                assert review.verdict.decision == expect, (home, tainted, marked)
        finally:
            policycli._FAKE[machine] = saved


def test_the_homes_the_rules_are_compared_under_differ_from_run_to_run() -> None:
    first, second = checks._unguessable_homes(), checks._unguessable_homes()
    assert first != second
    # (revision 49: the fake machines' homes with another last part of the same length; that
    # check() really loads under them is pinned in test_m4_rev49_review_fixes.py)
    assert first[0].startswith("C:\\Users\\")
    assert first[1].startswith("/home/")
    assert not {first[0], first[1]} & {"C:\\Users\\testuser", "/home/testuser"}


# ------------------------------------------------- R46-2 to R46-5


def _cargo(companions: list[dict[str, Any]], **allow_extra: Any) -> checks.Report:
    allow = {
        "id": "allow-cargo",
        "tool": ["Bash"],
        "action": "allow",
        "match": {"program": "cargo", "subcommand": ["test"]},
        **allow_extra,
    }
    commands = ["cargo test", "cargo test --lib", "cargo test -p x"]
    tests = (
        [bash(c, "allow") for c in commands]
        + [bash(c, "gray") for c in ("cargo publish", "echo hi", "true")]
        + [bash(c, "ask", tainted=True) for c in commands]
        + [bash(c, "ask", project_marked=True) for c in commands]
    )
    return shared_run([allow, *companions], tests)


def _cargo_companions(**extra: Any) -> list[dict[str, Any]]:
    return [
        {
            "id": f"ask-cargo-{tag}",
            "tool": ["Bash"],
            "action": "ask",
            "reason": "r",
            "match": {"program": "cargo", "subcommand": ["test"], field: True},
            **copy.deepcopy(extra),
        }
        for field, tag in ((T, "t"), (M, "m"))
    ]


def test_the_note_is_withdrawn_when_the_second_line_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # a stand-in lets a companion for Bash on Windows only through the first line, so that the
    # second line (the tests judged again) is what refuses
    monkeypatch.setattr(checks, "_companion_gap", lambda *_a, **_k: None)
    report = _cargo(_cargo_companions(platform=["windows"]))
    refusals = [f.message for f in report.findings if f.code == "allow-after-untrusted"]
    assert refusals
    assert all("was taken for its companion" in m for m in refusals)
    assert "companion" not in codes(report, "note")
    assert report.companion_failed == {"allow-cargo"}


def test_a_companion_that_lists_every_platform_is_as_wide_as_one_that_lists_none() -> None:
    report = _cargo(_cargo_companions(platform=["windows", "posix"]))
    assert not report.refused, [f.message for f in report.findings if f.level == "refuse"]
    assert "companion" in codes(report, "note")


def test_a_companion_for_one_platform_is_still_narrower() -> None:
    report = _cargo(_cargo_companions(platform=["posix"]))
    messages = [f.message for f in report.findings if f.code == "allow-after-untrusted"]
    assert messages
    assert all("its platform is narrower" in m for m in messages)


def test_a_companion_overruled_on_all_of_its_tests_is_still_reported() -> None:
    policy = MINI.replace(
        "tests:",
        "  - id: deny-wget\n    tool: [Bash, PowerShell]\n    match: { program: wget }\n"
        "    action: deny\n    reason: no\ntests:",
    )
    allow = {
        "id": "allow-cargo",
        "tool": ["Bash"],
        "action": "allow",
        "match": {"program": "cargo"},
    }
    companions = [
        {
            "id": f"ask-wget-cargo-{tag}",
            "tool": ["Bash"],
            "action": "ask",
            "reason": "r",
            "match": {"program": ["wget", "cargo"], field: True},
        }
        for field, tag in ((T, "t"), (M, "m"))
    ]
    wget = ["wget http://x.example/a", "wget -q http://x.example/b", "wget http://x.example/c"]
    tests = (
        [bash(c, "allow") for c in ("cargo test", "cargo test --lib", "cargo check")]
        + [bash(c, "gray") for c in ("ls -la", "echo hi", "git push")]
        + [bash(c, "deny", tainted=True) for c in wget]
        + [bash(c, "deny", project_marked=True) for c in wget]
    )
    report = shared_run([allow, *companions], tests, policy=policy)
    shadowed = [f.message for f in report.findings if f.code == "shadowed"]
    assert len(shadowed) == 2, shadowed
    assert all("overruled on every test it matches by deny-wget" in m for m in shadowed)
    assert "companion" in codes(report, "note")  # for cargo the two rules do take over


def test_companions_that_only_repeat_the_policy_are_still_not_warned_about() -> None:
    # (revision 46) the proposal's own companions next to the default policy's: no no-change.
    # Revision 49 (review R48-7): with ``-q`` this proposal was refused by tests-fail (the default
    # policy's own tests expect ``pytest -q`` to be gray), so the test only showed that a refused
    # proposal has neither warning. ``--co`` has no such test: the proposal is accepted.
    allow = {
        "id": "allow-pytest",
        "tool": ["Bash"],
        "action": "allow",
        "match": {"program": "pytest", "flags_any": ["--co"]},
    }
    companions = [
        {
            "id": f"ask-pytest-{tag}",
            "tool": ["Bash"],
            "action": "ask",
            "reason": "r",
            "match": {"program": "pytest", "flags_any": ["--co"], field: True},
        }
        for field, tag in ((T, "t"), (M, "m"))
    ]
    commands = ["pytest --co", "pytest --co tests", "pytest --co -x"]
    tests = (
        [bash(c, "allow") for c in commands]
        + [bash(c, "gray") for c in ("echo hi", "true", "podman ps")]
        + [bash(c, "ask", tainted=True) for c in commands]
        + [bash(c, "ask", project_marked=True) for c in commands]
    )
    report = shared_run([allow, *companions], tests, policy=default_policy_text())
    assert not report.refused, [f.message for f in report.findings if f.level == "refuse"]
    assert "companion" in codes(report, "note")
    assert not {"no-change", "shadowed"} & codes(report, "warn"), [
        f.message for f in report.findings if f.level == "warn"
    ]


def _corrected(index: int, machine: Platform, got: str) -> checks.Run:
    return checks.Run(
        index=index, new=True, machine=machine, tool="Bash", shown=f"t{index}", expect="ask",
        got=got, outcome="corrected",
    )  # fmt: skip


def test_the_first_five_tests_are_shown_with_every_line_they_have() -> None:
    runs = [_corrected(i, m, "gray") for i in range(1, 5) for m in MACHINES]
    runs += [_corrected(5, "windows", "allow"), _corrected(5, "posix", "gray")]
    runs += [_corrected(i, m, "gray") for i in (6, 7) for m in MACHINES]
    once = checks._once_per_test(runs, Counter(r.index for r in runs))
    lines, more = checks._first_tests(once)
    assert [(r.index, r.got, where) for r, where in lines] == [
        (1, "gray", ""),
        (2, "gray", ""),
        (3, "gray", ""),
        (4, "gray", ""),
        (5, "allow", " on windows"),
        (5, "gray", " on posix"),
    ]
    assert more == 2


def test_fewer_than_six_tests_leave_nothing_out() -> None:
    runs = [_corrected(i, m, "gray") for i in range(1, 6) for m in MACHINES]
    lines, more = checks._first_tests(checks._once_per_test(runs, Counter(r.index for r in runs)))
    assert len(lines) == 5
    assert more == 0
