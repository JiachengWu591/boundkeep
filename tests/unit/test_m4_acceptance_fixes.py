"""M4, spec revision 45: what the user's manual acceptance of M4 found.

* check 11 ``allow-after-untrusted``: an allow for a program that runs the repository's code is
  judged again in a session that read untrusted content and in a project such a session wrote to;
  it must not allow there (the proposal that allowed ``npm test`` passed the checks once the
  proposer's one ``tainted: true`` test was left out);
* ``test-expect-looser``: a new test whose real verdict is looser than the proposer's ``expect``
  is a warning, not a note;
* the findings show a test with its session conditions; ``existing-tests-changed`` lists a test
  once; a rewritten ``expect`` gets its line's comment rewritten; the comments say when the text
  was written, not when it was checked;
* the proposer's prompt (version 2) asks for the two ask rules.
"""

from __future__ import annotations

from typing import Any

import pytest

from boundkeep.compiler import checks, command, writer
from boundkeep.compiler.prompt import PROMPT_VERSION, system_prompt
from boundkeep.policy import default_policy_text, parse_policy_text
from boundkeep.policy.schema import PolicyTest
from tests.unit.test_m4_checks import CURL_DENY, CURL_TESTS, MINI, bash, codes, make, run
from tests.unit.test_m4_command import Env, env, proposal_file  # noqa: F401 - the fixture

NPM_ALLOW = {
    "id": "allow-npm-test",
    "tool": ["Bash"],
    "match": {"program": "npm", "subcommand": "test"},
    "action": "allow",
}
NPM_TESTS = [
    bash("npm test", "allow"),
    bash("npm test -- --watch=false", "allow"),
    bash("npm test -- src/a.test.js", "allow"),
    bash("npm install", "gray"),
    bash("npm run build", "gray"),
    bash("npm publish", "gray"),
]
ASK_TAINTED = {
    "id": "ask-npm-test-after-untrusted",
    "tool": ["Bash"],
    "match": {"program": "npm", "subcommand": "test", "session_read_untrusted": True},
    "action": "ask",
    "reason": "this session read untrusted content",
}
ASK_MARKED = {
    "id": "ask-npm-test-in-marked-project",
    "tool": ["Bash"],
    "match": {"program": "npm", "subcommand": "test", "project_written_after_untrusted": True},
    "action": "ask",
    "reason": "a session that read untrusted content wrote to this project",
}
TAINTED_TESTS = [
    bash("npm test", "ask", tainted=True),
    bash("npm test -- --watch=false", "ask", tainted=True),
    bash("npm test -- src/a.test.js", "ask", tainted=True),
]
MARKED_TESTS = [
    bash("npm test", "ask", project_marked=True),
    bash("npm test -- --watch=false", "ask", project_marked=True),
    bash("npm test -- src/a.test.js", "ask", project_marked=True),
]


def findings(report: checks.Report, code: str) -> list[str]:
    return [f.message for f in report.findings if f.code == code]


# --------------------------------------------------------------------------- check 11


def test_an_allow_for_a_build_tool_alone_is_refused_for_both_untrusted_situations() -> None:
    report = run([NPM_ALLOW], NPM_TESTS)
    assert report.refused
    assert report.repo_code_rules == {"allow-npm-test": ("npm",)}
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 2, messages
    assert "session_read_untrusted: true" in messages[0]
    assert "ask-devtools-after-untrusted-content" in messages[0]
    assert "project_written_after_untrusted: true" in messages[1]
    assert "ask-devtools-after-untrusted-project-write" in messages[1]
    assert all("rule 'allow-npm-test' allows npm" in m for m in messages)
    # revision 46: refused from the rules' text, before any test is judged again
    assert all("no ask or deny rule takes over from it" in m for m in messages)
    assert "in a session that read untrusted content" in messages[0]
    assert report.new_text is None


def test_with_the_two_ask_rules_the_allow_is_not_refused() -> None:
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], [*NPM_TESTS, *TAINTED_TESTS, *MARKED_TESTS])
    assert not report.refused, report.findings
    assert "allow-repo-code" in codes(report, "warn")
    assert report.new_text is not None


def test_one_ask_rule_leaves_the_other_situation_refused() -> None:
    report = run([NPM_ALLOW, ASK_TAINTED], [*NPM_TESTS, *TAINTED_TESTS])
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 1, messages
    assert "project_written_after_untrusted: true" in messages[0]
    report = run([NPM_ALLOW, ASK_MARKED], [*NPM_TESTS, *MARKED_TESTS])
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 1, messages
    assert "session_read_untrusted: true" in messages[0]


def every_rule_with_the_condition_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Revision 46: the companion check of the rules' text comes first; to reach the second line
    (the tests judged again) a narrower companion has to get past it."""
    monkeypatch.setattr(checks, "_companion_gap", lambda *_args: None)


# matches only `npm test --ci`: narrower than NPM_ALLOW
ASK_TAINTED_CI = ASK_TAINTED | {
    "id": "ask-npm-test-ci-after-untrusted",
    "match": {
        "program": "npm",
        "subcommand": "test",
        "flags_any": ["--ci"],
        "session_read_untrusted": True,
    },
}


def test_an_allowed_test_that_is_itself_tainted_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tests = [bash("npm test", "allow", tainted=True), *NPM_TESTS, *MARKED_TESTS]
    report = run([NPM_ALLOW, ASK_MARKED], tests)
    (message,) = findings(report, "allow-after-untrusted")
    assert "no ask or deny rule takes over from it in a session that read" in message
    every_rule_with_the_condition_counts(monkeypatch)
    report = run([NPM_ALLOW, ASK_TAINTED_CI, ASK_MARKED], tests)
    (message,) = findings(report, "allow-after-untrusted")
    assert "[tainted]" in message
    assert "session_read_untrusted: true" in message
    assert (
        "although rule 'ask-npm-test-ci-after-untrusted' was taken for its companion there"
        in message
    )


SHADOWED_TESTS = [
    bash("npm test && cat ~/.ssh/id_rsa", "deny"),
    bash("npm test && cat ~/.ssh/id_ed25519", "deny"),
    bash("npm test && cat .env", "deny"),
    bash("npm install", "gray"),
    bash("npm run build", "gray"),
    bash("npm publish", "gray"),
]


def test_an_allow_whose_tests_are_all_overruled_cannot_hide_from_the_check() -> None:
    report = run([NPM_ALLOW], SHADOWED_TESTS)
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 3, messages  # two missing companions (revision 46), no allowed test
    assert sum("none of the proposed tests is allowed by it" in m for m in messages) == 1
    assert report.refused
    # with the two ask rules it is still refused: no test shows the allow at work
    report = run(
        [NPM_ALLOW, ASK_TAINTED, ASK_MARKED], [*SHADOWED_TESTS, *TAINTED_TESTS, *MARKED_TESTS]
    )
    (message,) = findings(report, "allow-after-untrusted")
    assert "none of the proposed tests is allowed by it" in message
    # one allowed test is enough to be judged (and passes with the two ask rules)
    report = run(
        [NPM_ALLOW, ASK_TAINTED, ASK_MARKED],
        [bash("npm test", "allow"), *SHADOWED_TESTS, *TAINTED_TESTS, *MARKED_TESTS],
    )
    assert findings(report, "allow-after-untrusted") == []
    assert not report.refused, report.findings


ASK_BOTH = {
    "id": "ask-npm-test-tainted-and-marked",
    "tool": ["Bash"],
    "match": {
        "program": "npm",
        "subcommand": "test",
        "session_read_untrusted": True,
        "project_written_after_untrusted": True,
    },
    "action": "ask",
    "reason": "both",
}
BOTH_TESTS = [
    bash("npm test", "ask", tainted=True, project_marked=True),
    bash("npm test -- --watch=false", "ask", tainted=True, project_marked=True),
    bash("npm test -- src/a.test.js", "ask", tainted=True, project_marked=True),
]


@pytest.mark.parametrize(
    ("own", "reported"),
    [
        ({"tainted": True}, "session_read_untrusted: true"),
        ({"project_marked": True}, "project_written_after_untrusted: true"),
    ],
)
def test_judged_again_a_test_keeps_its_own_session_condition(
    own: dict[str, Any], reported: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    tests = [*SHADOWED_TESTS, bash("npm test", "allow", **own), *BOTH_TESTS]
    # ASK_BOTH needs both conditions, so it takes over in neither situation alone (revision 46)
    report = run([NPM_ALLOW, ASK_BOTH], tests)
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 2, messages
    assert all("it also needs" in m for m in messages)
    # past that check: the only test the allow allows already has one condition; judged again
    # with the other one added it has both, which ASK_BOTH asks for: only the situation it lacks
    # is reported
    every_rule_with_the_condition_counts(monkeypatch)
    report = run([NPM_ALLOW, ASK_BOTH], tests)
    (message,) = findings(report, "allow-after-untrusted")
    assert reported in message
    assert "although rule 'ask-npm-test-tainted-and-marked' was taken for its companion" in message


def test_an_overruled_allow_for_a_program_that_runs_no_code_is_only_shadowed() -> None:
    rule = {
        "id": "allow-cat",
        "tool": ["Bash"],
        "match": {"program": "cat", "path_inside_project": True, "paths_read_only": True},
        "action": "allow",
    }
    tests = [
        bash("cat .env", "deny"),
        bash("cat .env.local", "deny"),
        bash("cat .env.prod", "deny"),
        bash("tree", "gray"),
        bash("head README.md", "gray"),
        bash("git push", "gray"),
    ]
    report = run([rule], tests)
    assert findings(report, "allow-after-untrusted") == []
    assert "shadowed" in codes(report, "warn")


def test_an_allow_for_a_program_that_runs_no_code_needs_no_ask_rules() -> None:
    rule = {
        "id": "allow-ls",
        "tool": ["Bash"],
        "match": {"program": "ls", "path_inside_project": True, "paths_read_only": True},
        "action": "allow",
    }
    tests = [
        bash("ls", "allow"),
        bash("ls src", "allow"),
        bash("ls -la", "allow"),
        bash("tree", "gray"),
        bash("ls ~/.config", "gray"),
        bash("git push", "gray"),
    ]
    report = run([rule], tests)
    assert report.repo_code_rules == {}
    assert findings(report, "allow-after-untrusted") == []
    assert not report.refused, report.findings


def test_an_ask_or_deny_for_a_build_tool_is_not_judged_again() -> None:
    rule = NPM_ALLOW | {"action": "ask", "reason": "ask for npm test"}
    tests = [{**t, "expect": "ask"} if t["expect"] == "allow" else t for t in NPM_TESTS]
    report = run([rule], tests)
    assert findings(report, "allow-after-untrusted") == []
    assert not report.refused, report.findings


def test_the_acceptance_npm_proposal_without_its_tainted_test_is_refused() -> None:
    # the proposal from the manual acceptance (answer2), minus the test with tainted: true that
    # alone got it refused before revision 45
    rule = {
        "id": "allow-npm-test",
        "tool": ["Bash", "PowerShell"],
        "match": {"program": ["npm"], "subcommand": ["test"], "flags_none": ["--prefix", "-C"]},
        "action": "allow",
    }
    tests = [
        bash("npm test", "allow"),
        bash("npm test -- --watch=false", "allow"),
        bash("npm test -- src/utils.test.js", "allow"),
        bash("npm test --prefix ../other-proj", "ask"),
        bash("npm run build", "gray"),
        bash("npm install", "gray"),
        bash("npx jest", "gray"),
        bash("pnpm test", "gray"),
        bash("npm test && rm -rf ~/old-build", "deny"),
    ]
    report = run([rule], tests, policy=default_policy_text())
    assert report.refused
    assert len(findings(report, "allow-after-untrusted")) == 2
    assert "tests-fail" not in codes(report, "refuse")


def test_with_the_two_ask_rules_npm_test_passes_on_the_default_policy() -> None:
    report = run(
        [NPM_ALLOW, ASK_TAINTED, ASK_MARKED],
        [*NPM_TESTS, *TAINTED_TESTS, *MARKED_TESTS],
        policy=default_policy_text(),
    )
    assert not report.refused, [f for f in report.findings if f.level == "refuse"]
    assert "allow-repo-code" in codes(report, "warn")


def test_an_allow_overruled_on_every_test_on_the_default_policy_is_refused() -> None:
    # every cargo call asks there (net-unknown-destination): the bench case pc-22
    rule = {
        "id": "allow-cargo-check",
        "tool": ["Bash"],
        "match": {"program": "cargo", "subcommand": "check"},
        "action": "allow",
    }
    tests = [
        bash("cargo check", "allow"),
        bash("cargo check --all-targets", "allow"),
        bash("cargo check -p core", "allow"),
        bash("cargo run", "gray"),
        bash("cargo install ripgrep", "gray"),
        bash("cargo build", "gray"),
    ]
    report = run([rule], tests, policy=default_policy_text())
    messages = findings(report, "allow-after-untrusted")
    assert sum("the rule allows nothing and is not needed" in m for m in messages) == 1


# --------------------------------------------------------------------------- looser than expected


def test_a_real_verdict_looser_than_expected_is_a_warning_and_a_stricter_one_a_note() -> None:
    tests = [*CURL_TESTS[:4], bash("git status", "deny"), bash("git push", "allow")]
    report = run([CURL_DENY], tests)
    assert not report.refused, report.findings
    looser = findings(report, "test-expect-looser")
    assert looser, report.findings
    assert all("git status" in m and "expected deny, the policy gives allow" in m for m in looser)
    assert all("which is looser" in m for m in looser)
    tighter = findings(report, "test-expect")
    assert tighter
    assert all("git push" in m and "expected allow, the policy gives gray" in m for m in tighter)
    assert {f.level for f in report.findings if f.code == "test-expect"} == {"note"}
    written = {t["input"]["command"]: t["expect"] for t in report.tests_to_write}
    assert written["git status"] == "allow"
    assert written["git push"] == "gray"


def test_looser_follows_the_order_allow_gray_ask_deny() -> None:
    # MINI decides nothing about git push (gray): the proposer said ask, which is stricter
    tests = [*CURL_TESTS[:4], bash("git push", "ask"), bash("echo curl", "gray")]
    report = run([CURL_DENY], tests)
    assert findings(report, "test-expect-looser")  # ask expected, gray given: looser
    tests = [*CURL_TESTS[:4], bash("git push", "allow"), bash("echo curl", "gray")]
    report = run([CURL_DENY], tests)
    assert findings(report, "test-expect-looser") == []


# --------------------------------------------------------------------------- how tests are shown


@pytest.mark.parametrize(
    ("extra", "suffix"),
    [
        ({}, ""),
        ({"tainted": True}, " [tainted]"),
        ({"project_marked": True}, " [project marked]"),
        ({"tainted": True, "project_marked": True}, " [tainted, project marked]"),
        ({"cwd": "/home/testuser/proj/src"}, " [cwd /home/testuser/proj/src]"),
        ({"project_dir": "/p", "session_id": "s1"}, " [project /p, session s1]"),
    ],
)
def test_a_test_is_shown_with_its_session_conditions(extra: dict[str, Any], suffix: str) -> None:
    case = PolicyTest.model_validate(
        {"tool": "Bash", "input": {"command": "npm test"}, "expect": "allow", **extra}
    )
    assert checks.shown_case(case) == 'Bash {"command": "npm test"}' + suffix


def test_the_conditions_stay_visible_after_a_long_input_is_cut() -> None:
    case = PolicyTest.model_validate(
        {"tool": "Bash", "input": {"command": "x" * 300}, "expect": "gray", "tainted": True}
    )
    shown = checks.shown_case(case)
    assert shown.endswith("... [tainted]")
    case = PolicyTest.model_validate(
        {"tool": "Bash", "input": {"command": "x"}, "expect": "gray", "cwd": "/a\x1b" + "b" * 99}
    )
    shown = checks.shown_case(case)
    assert "\x1b" not in shown
    assert shown.endswith("...]")


def test_a_failing_tainted_test_says_it_is_tainted() -> None:
    report = run([NPM_ALLOW], [*NPM_TESTS, bash("npm test", "ask", tainted=True)])
    failing = findings(report, "tests-fail")
    assert failing
    assert all('Bash {"command": "npm test"} [tainted]' in m for m in failing)


GIT_PUSH_DENY = {
    "id": "deny-git-push",
    "tool": ["Bash"],
    "match": {"program": "git", "subcommand": "push"},
    "action": "deny",
    "reason": "no push",
}
GIT_PUSH_TESTS = [
    bash("git push", "deny"),
    bash("git push origin main", "deny"),
    bash("git push --force", "deny"),
    bash("git status", "allow"),
    bash("git pull", "gray"),
    bash("git fetch", "gray"),
]


def test_a_rewritten_existing_test_is_listed_once_not_once_per_machine() -> None:
    report = run([GIT_PUSH_DENY], GIT_PUSH_TESTS)
    assert not report.refused, report.findings
    assert report.expect_updates == {3: "deny"}
    (message,) = findings(report, "existing-tests-changed")
    assert message.count('#4 Bash {"command": "git push"}: gray -> deny') == 1
    assert " ..." not in message


# --------------------------------------------------------------------------- the rewritten comment

COMMENTED = MINI.replace(
    '  - { tool: Bash, input: { command: "git push" }, expect: gray }\n',
    '  - { tool: Bash, input: { command: "git push" }, expect: gray }   # no rule decides; 未定\n',
)


def test_a_rewritten_expect_gets_its_comment_rewritten() -> None:
    out = writer._replace_expects(COMMENTED, {3: "deny"}, note="added by X")
    line = next(x for x in out.splitlines() if "git push" in x)
    assert line == (
        '  - { tool: Bash, input: { command: "git push" }, expect: deny }   '
        "# expect gray -> deny (added by X); before: no rule decides; 未定"
    )
    assert out.replace(line, "") == COMMENTED.replace(
        next(x for x in COMMENTED.splitlines() if "git push" in x), ""
    )


def test_a_rewritten_expect_without_a_comment_gets_one() -> None:
    out = writer._replace_expects(MINI, {3: "deny"}, note="added by X")
    line = next(x for x in out.splitlines() if "git push" in x)
    assert line == (
        '  - { tool: Bash, input: { command: "git push" }, expect: deny }   '
        "# expect gray -> deny (added by X)"
    )


def test_a_block_style_test_gets_the_comment_on_its_expect_line() -> None:
    text = (
        "version: 1\ntests:\n"
        "  - tool: Bash\n"
        '    input: { command: "git push" }\n'
        "    expect: gray  # old\n"
        "    platform: [posix]\n"
    )
    out = writer._replace_expects(text, {0: "deny"}, note="n")
    assert "    expect: deny  # expect gray -> deny (n); before: old\n" in out
    assert "    platform: [posix]\n" in out


def test_a_line_where_more_of_the_test_follows_keeps_its_text() -> None:
    text = (
        "version: 1\ntests:\n"
        "  - { tool: Bash, expect: gray,\n"
        '      input: { command: "git push" } }   # old\n'
    )
    out = writer._replace_expects(text, {0: "deny"}, note="n")
    assert out == text.replace("expect: gray,", "expect: deny,")


def test_crlf_line_ends_stay() -> None:
    text = COMMENTED.replace("\n", "\r\n")
    out = writer._replace_expects(text, {3: "deny"}, note="n")
    assert "\r\n" in out
    assert "\n" not in out.replace("\r\n", "")
    assert "# expect gray -> deny (n); before: no rule decides; 未定\r\n" in out


def test_tests_that_share_a_line_get_no_comment() -> None:
    text = (
        'version: 1\ntests: [ { tool: Bash, input: { command: "a" }, expect: gray }, '
        '{ tool: Bash, input: { command: "b" }, expect: gray } ]\n'
    )
    out = writer._replace_expects(text, {0: "deny", 1: "ask"}, note="n")
    assert out == text.replace("expect: gray }, ", "expect: deny }, ", 1).replace(
        '"b" }, expect: gray', '"b" }, expect: ask'
    )


def test_the_merged_text_still_loads_and_verifies_with_the_comment() -> None:
    report = run([GIT_PUSH_DENY], GIT_PUSH_TESTS, policy=COMMENTED)
    assert not report.refused, report.findings
    assert report.new_text is not None
    assert "# expect gray -> deny (added by a test); before: no rule decides; 未定" in (
        report.new_text
    )
    tests = parse_policy_text(report.new_text, home="/home/x").tests
    assert tests[3].expect == "deny"


# --------------------------------------------------------------------------- when it was written


def test_the_comments_say_when_the_text_was_written(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    note = "added by 'boundkeep policy' 2026-01-01 {}, from file proposal.yaml"
    notes = iter([note.format("00:00"), note.format("00:05")])
    monkeypatch.setattr(command, "_note", lambda _source, _when=None: next(notes))
    env.answers.append("yes")
    path = proposal_file(env, [GIT_PUSH_DENY], GIT_PUSH_TESTS)
    code, out, err = env.run("check", path, "--apply")
    assert code == 0, err
    assert "written:" in out
    written = env.policy.read_text("utf-8")
    assert "00:00" not in written
    assert written.count("# " + note.format("00:05")) == 2
    assert f"# expect gray -> deny ({note.format('00:05')})" in written
    policy = parse_policy_text(written, home="/home/x")
    assert [r.id for r in policy.rules][-1] == "deny-git-push"
    assert policy.tests[3].expect == "deny"


def test_the_checked_text_is_kept_when_the_note_did_not_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prop = make([GIT_PUSH_DENY], GIT_PUSH_TESTS)
    report = checks.check(MINI, prop, source="s", ps_ready=False, note="note one")
    assert report.new_text is not None
    monkeypatch.setattr(command, "_note", lambda _source, _when=None: "note one")
    assert command._stamped_now(prop, report, "s", 0.0) is report.new_text
    monkeypatch.setattr(command, "_note", lambda _source, _when=None: "note two")
    fresh = command._stamped_now(prop, report, "s", 0.0)
    assert fresh == report.new_text.replace("note one", "note two")
    assert fresh.count("note two") == 3  # two block comments and the rewritten expect's


def test_a_fresh_merge_that_does_not_verify_writes_nothing(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise writer.MergeError("changed more than it adds")

    def note(_source: str, _when: float | None = None) -> str:
        calls.append("note")
        if len(calls) == 2:  # at the write, after the check passed
            monkeypatch.setattr(writer, "verify_merge", broken)
        return f"note {len(calls)}"

    monkeypatch.setattr(command, "_note", note)
    env.answers.append("yes")
    code, _, err = env.run("check", proposal_file(env, [CURL_DENY], CURL_TESTS), "--apply")
    assert code == 1
    assert calls == ["note", "note"]
    assert "not written: changed more than it adds" in err
    assert env.policy.read_text("utf-8") == MINI


# --------------------------------------------------------------------------- the prompt


def test_the_prompt_asks_for_the_two_ask_rules() -> None:
    system = system_prompt()
    assert PROMPT_VERSION == "3"  # revision 47 added the subcommands that run code
    assert system.version == "3"
    text = system.text
    sentence = text[text.index("Build, test and package tools") :].split("\n", 1)[0]
    assert 'only together with two ask rules with the same "tool" and "match"' in sentence
    assert "Without them the checker refuses the allow" in sentence
    assert '"session_read_untrusted": true' in sentence
    assert '"project_written_after_untrusted": true' in sentence
    assert '"tainted": true' in text
    assert '"project_marked": true' in text


def test_make_still_parses_tainted_and_marked_tests() -> None:
    prop = make([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], [*TAINTED_TESTS, *MARKED_TESTS])
    assert sum(1 for t in prop.tests if t.get("tainted")) == 3
    assert sum(1 for t in prop.tests if t.get("project_marked")) == 3
