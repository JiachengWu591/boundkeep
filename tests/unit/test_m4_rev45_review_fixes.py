"""M4, spec revision 46: what the review of revision 45 found (docs/reviews/M4-rev45-review.md).

* R45-1: check 11 also checks the rules' text: for each of the two untrusted situations an allow
  for a program that runs the repository's code needs an ask or deny rule that takes every action
  the allow takes (a companion narrower than the allow got past the tests alone: PowerShell's
  ``npm test`` stayed allowed after untrusted content);
* R45-2: a proposal written the way check 11 asks gets no ``shadowed`` / ``conflict`` warnings
  for its companions, but one ``companion`` note;
* O-2: an existing test whose ``expect`` is a block scalar is refused by name, and a merged text
  that does not load is not called the user's file;
* R45-3: the comments, the history entry and the backup name share one time;
* R45-5: ``test-expect`` / ``test-expect-looser`` list each test once.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

from boundkeep import policycli
from boundkeep.compiler import checks, command, writer
from boundkeep.normalize.model import Platform
from boundkeep.policy import Rule, default_policy_text, parse_policy_text
from tests.unit.test_m4_acceptance_fixes import (
    ASK_MARKED,
    ASK_TAINTED,
    MARKED_TESTS,
    NPM_ALLOW,
    NPM_TESTS,
    TAINTED_TESTS,
    findings,
)
from tests.unit.test_m4_checks import CURL_DENY, CURL_TESTS, MINI, bash, codes
from tests.unit.test_m4_checks import make as shared_make
from tests.unit.test_m4_checks import run as shared_run
from tests.unit.test_m4_command import Env, env, proposal_file  # noqa: F401 - the fixture

TAINTED_FIELD = "session_read_untrusted"
MARKED_FIELD = "project_written_after_untrusted"


def unshared(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A copy without shared lists (yaml.safe_dump writes those as anchors, which proposals
    refuse)."""
    copied: list[dict[str, Any]] = json.loads(json.dumps(items))
    return copied


def run(
    rules: list[dict[str, Any]], tests: list[dict[str, Any]], policy: str = MINI
) -> checks.Report:
    return shared_run(unshared(rules), unshared(tests), policy)


def make(rules: list[dict[str, Any]], tests: list[dict[str, Any]]) -> Any:
    return shared_make(unshared(rules), unshared(tests))


def companions(**change: Any) -> list[dict[str, Any]]:
    """ASK_TAINTED and ASK_MARKED with the same change to both."""
    out = []
    for rule in (ASK_TAINTED, ASK_MARKED):
        new = dict(rule)
        for key, value in change.items():
            if key == "match":
                old = rule["match"]
                assert isinstance(old, dict)
                new["match"] = value | {
                    k: v for k, v in old.items() if k in (TAINTED_FIELD, MARKED_FIELD)
                }
            elif value is None:
                new.pop(key, None)
            else:
                new[key] = value
        out.append(new)
    return out


ALL_TESTS = [*NPM_TESTS, *TAINTED_TESTS, *MARKED_TESTS]


# --------------------------------------------------------------------------- R45-1


def test_companions_for_bash_only_do_not_cover_an_allow_for_powershell_too() -> None:
    allow = NPM_ALLOW | {"tool": ["Bash", "PowerShell"]}
    report = run([allow, ASK_TAINTED, ASK_MARKED], ALL_TESTS)
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 2, messages
    assert "'ask-npm-test-after-untrusted' has session_read_untrusted" in messages[0]
    assert "'ask-npm-test-in-marked-project' has project_written_after_untrusted" in messages[1]
    assert all("its tool does not take PowerShell" in m for m in messages)
    assert report.new_text is None
    # the same companions with both tools pass
    report = run([allow, *companions(tool=["Bash", "PowerShell"])], ALL_TESTS)
    assert findings(report, "allow-after-untrusted") == []
    assert not report.refused, report.findings


def test_companions_for_one_subcommand_do_not_cover_an_allow_for_the_whole_program() -> None:
    allow = NPM_ALLOW | {"id": "allow-npm", "match": {"program": "npm"}}
    tests = [*NPM_TESTS[:3], bash("ls", "gray"), bash("pnpm test", "gray"), bash("make", "gray")]
    report = run([allow, ASK_TAINTED, ASK_MARKED], [*tests, *TAINTED_TESTS, *MARKED_TESTS])
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 2, messages
    assert all("it also needs subcommand, which the allow does not" in m for m in messages)


def test_a_companion_may_be_wider_than_the_allow() -> None:
    # the default policy's shape: only the programs (a superset) and the session condition
    wide = companions(match={"program": ["npm", "pnpm"]})
    report = run([NPM_ALLOW, *wide], ALL_TESTS)
    assert findings(report, "allow-after-untrusted") == []
    assert report.companions == {
        "allow-npm-test": {
            TAINTED_FIELD: "ask-npm-test-after-untrusted",
            MARKED_FIELD: "ask-npm-test-in-marked-project",
        }
    }
    # no tool at all, and deny instead of ask, take over too
    report = run([NPM_ALLOW, *companions(tool=None, action="deny")], [
        *NPM_TESTS, *[t | {"expect": "deny"} for t in TAINTED_TESTS + MARKED_TESTS]
    ])  # fmt: skip
    assert findings(report, "allow-after-untrusted") == []


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"match": {"program": "npm", "subcommand": "test", "flags_any": ["--ci"]}},
         "it also needs flags_any, which the allow does not"),
        ({"match": {"program": "npm", "subcommand": "run"}}, "its subcommand leaves out test"),
        ({"platform": ["posix"]}, "its platform is narrower than the allow's (which has none)"),
        ({"tool": ["PowerShell"]}, "its tool does not take Bash"),
    ],
)  # fmt: skip
def test_a_narrower_companion_is_refused_with_the_reason(change: dict[str, Any], why: str) -> None:
    report = run([NPM_ALLOW, *companions(**change)], ALL_TESTS)
    messages = findings(report, "allow-after-untrusted")
    assert messages, report.findings
    assert any(why in m for m in messages), messages


def test_a_near_miss_is_named_only_when_it_shares_a_program() -> None:
    allow = NPM_ALLOW | {"match": {"program": ["npm", "pnpm"], "subcommand": "test"}}
    report = run([allow, ASK_TAINTED, ASK_MARKED], ALL_TESTS)
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 2, messages
    assert all("its program leaves out pnpm" in m for m in messages)
    report = run([NPM_ALLOW, *companions(match={"program": "pnpm", "subcommand": "test"})],
                 ALL_TESTS)  # fmt: skip
    messages = findings(report, "allow-after-untrusted")
    assert len(messages) == 2, messages
    assert all("does not take over:" not in m for m in messages)


def test_the_proposals_own_near_miss_is_named_before_a_rule_of_the_policy() -> None:
    allow = {  # no tool: every tool, which the default policy's ask rules (two tools) miss
        "id": "allow-pytest-any-tool",
        "match": {"program": "pytest"},
        "action": "allow",
    }
    narrow = {
        "id": "ask-pytest-bash-after-untrusted",
        "tool": ["Bash"],
        "match": {"program": "pytest", TAINTED_FIELD: True},
        "action": "ask",
        "reason": "r",
    }
    report = run([allow, narrow], [bash("pytest", "allow")], policy=default_policy_text())
    messages = findings(report, "allow-after-untrusted")
    tainted = next(m for m in messages if "in a session that read untrusted content" in m)
    assert "'ask-pytest-bash-after-untrusted' has session_read_untrusted" in tainted
    marked = next(m for m in messages if "in a project a session" in m)
    assert "'ask-devtools-after-untrusted-project-write' has" in marked
    assert "its tool does not take every tool (the allow lists none)" in marked


def test_the_default_policys_own_ask_rules_are_companions_for_its_dev_tools() -> None:
    allow = {
        "id": "allow-pytest-anywhere",
        "tool": ["Bash"],
        "match": {"program": "pytest"},
        "action": "allow",
    }
    tests = [
        bash("pytest", "allow"),
        bash("pytest -x", "allow"),
        bash("pytest tests/unit", "allow"),
        bash("pytestx", "gray"),
        bash("make test", "gray"),
        bash("pip install x", "gray"),
    ]
    report = run([allow], tests, policy=default_policy_text())
    assert findings(report, "allow-after-untrusted") == []
    (note,) = findings(report, "companion")
    assert "'ask-devtools-after-untrusted-content' (already in the policy)" in note
    assert "'ask-devtools-after-untrusted-project-write' (already in the policy)" in note


def rule(data: dict[str, Any]) -> Rule:
    return Rule.model_validate(data | {"reason": data.get("reason", "r")}
                               if data["action"] != "allow" else data)  # fmt: skip


@pytest.mark.parametrize(
    ("allow_match", "companion_match", "covered"),
    [
        # path_glob's qualifiers go with it
        ({"program": "make", "path_glob": ["**/src/**"], "access": "read"},
         {"program": "make", "path_glob": ["**/src/**"]}, False),
        ({"program": "make", "path_glob": ["**/src/**"], "access": "read"},
         {"program": "make", "path_glob": ["**/src/**"], "access": "read"}, True),
        # a field the companion leaves out narrows nothing
        ({"program": "make", "path_inside_project": True, "flags_none": ["-C"]},
         {"program": "make"}, True),
        # lists compare as sets
        ({"program": ["make", "npm"], "subcommand": ["test", "check"]},
         {"program": ["npm", "make"], "subcommand": ["check", "test"]}, True),
        ({"program": "make", "flags_none": ["-C", "-f"]},
         {"program": "make", "flags_none": ["-C"]}, False),
        # a wider flags_none matches less: `make -f x` is the allow's, not the companion's
        ({"program": "make", "flags_none": ["-C"]},
         {"program": "make", "flags_none": ["-C", "-f"]}, False),
        # only the program and subcommand lists may be wider
        ({"program": "make", "flags_any": ["-k"]},
         {"program": "make", "flags_any": ["-k", "-j"]}, False),
    ],
)  # fmt: skip
def test_companion_gap_by_field(
    allow_match: dict[str, Any], companion_match: dict[str, Any], covered: bool
) -> None:
    allow = rule({"id": "a", "tool": ["Bash"], "match": allow_match, "action": "allow"})
    companion = rule({"id": "c", "tool": ["Bash"], "action": "ask",
                      "match": companion_match | {TAINTED_FIELD: True}})  # fmt: skip
    assert (checks._companion_gap(companion, allow, TAINTED_FIELD) is None) is covered


@pytest.mark.parametrize(
    ("allow_tool", "companion_tool", "covered"),
    [
        (["Bash"], ["Ba*"], True),
        (["Bash*"], ["Ba*"], True),
        (["Bash*"], ["Bash"], False),
        (["Bash"], None, True),
        (None, ["Bash", "PowerShell"], False),
    ],
)
def test_companion_gap_by_tool(
    allow_tool: list[str] | None, companion_tool: list[str] | None, covered: bool
) -> None:
    assert (checks._tool_gap(
        None if companion_tool is None else tuple(companion_tool),
        None if allow_tool is None else tuple(allow_tool),
    ) is None) is covered  # fmt: skip


# The design rests on this: a rule the companion check accepts takes over from the allow on every
# action, as the real matcher judges it (both fake machines).

_COMMANDS = (
    "npm test", "npm test --ci", "npm test --prefix ../x", "npm run build", "npm run test",
    "pnpm test", "pnpm test --ci", "make test", "make", "npm test -- --ci", "npm",
)  # fmt: skip
_PROGRAMS = st.lists(st.sampled_from(["npm", "pnpm", "make"]), min_size=1, max_size=3,
                     unique=True)  # fmt: skip
_SUBS = st.one_of(st.none(), st.lists(st.sampled_from(["test", "run", "build"]), min_size=1,
                                      max_size=2, unique=True))  # fmt: skip
_FLAGS = st.one_of(st.none(), st.just(["--ci"]), st.just(["--prefix"]),
                   st.just(["--ci", "--prefix"]))  # fmt: skip
_TOOLS = st.sampled_from([None, ["Bash"], ["Bash", "PowerShell"], ["Ba*"], ["PowerShell"]])
_PLATFORMS = st.sampled_from([None, ["posix"], ["windows"], ["windows", "posix"]])


_POOLS: dict[str, list[str]] = {
    "program": ["npm", "pnpm", "make"],
    "subcommand": ["test", "run", "build"],
    "flags_any": ["--ci", "--prefix"],
    "flags_none": ["--ci", "--prefix"],
}


def _disjoint_flags(out: dict[str, Any]) -> dict[str, Any]:
    if out.get("flags_any") and out.get("flags_none"):
        left = [f for f in out["flags_none"] if f not in out["flags_any"]]
        if left:
            out["flags_none"] = left
        else:
            out.pop("flags_none")
    return out


@st.composite
def _match(draw: st.DrawFn) -> dict[str, Any]:
    out: dict[str, Any] = {"program": draw(_PROGRAMS)}
    for key, strategy in (("subcommand", _SUBS), ("flags_any", _FLAGS), ("flags_none", _FLAGS)):
        value = draw(strategy)
        if value is not None:
            out[key] = value
    return _disjoint_flags(out)


@st.composite
def _near(draw: st.DrawFn, match: dict[str, Any]) -> dict[str, Any]:
    """A companion's match near ``match``: each field kept, dropped, widened or narrowed, and
    maybe one field added (most such pairs sit right at the edge of the companion check)."""
    out: dict[str, Any] = {}
    for key, value in match.items():
        how = draw(st.sampled_from(["keep", "drop", "add", "remove"]))
        extra = [v for v in _POOLS[key] if v not in value]
        if how == "keep":
            out[key] = list(value)
        elif how == "add" and extra:
            out[key] = [*value, draw(st.sampled_from(extra))]
        elif how == "remove":
            out[key] = value[1:] if len(value) > 1 else [draw(st.sampled_from(_POOLS[key]))]
        elif how == "drop" and key != "program":
            continue
        else:
            out[key] = list(value)
    missing = [k for k in _POOLS if k not in out]
    if missing and draw(st.integers(0, 3)) == 0:
        key = draw(st.sampled_from(missing))
        out[key] = [draw(st.sampled_from(_POOLS[key]))]
    return _disjoint_flags(out)


@settings(max_examples=600, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    allow_match=_match(),
    allow_tool=st.sampled_from([["Bash"], ["Bash", "PowerShell"]]),
    allow_platform=_PLATFORMS,
    data=st.data(),
    session_field=st.sampled_from([TAINTED_FIELD, MARKED_FIELD]),
    action=st.sampled_from(["ask", "deny"]),
)
def test_an_accepted_companion_takes_over_on_every_action(
    allow_match: dict[str, Any],
    allow_tool: list[str],
    allow_platform: list[str] | None,
    data: st.DataObject,
    session_field: str,
    action: str,
) -> None:
    # mostly near the allow (kept, dropped, widened, narrowed), where the check's edges are
    companion_match = data.draw(st.one_of(_near(allow_match), _near(allow_match), _match()))
    companion_tool = data.draw(st.one_of(st.none(), st.just(allow_tool), _TOOLS))
    companion_platform = data.draw(st.one_of(st.none(), st.just(allow_platform), _PLATFORMS))
    allow: dict[str, Any] = {"id": "a", "tool": allow_tool, "match": allow_match,
                             "action": "allow"}  # fmt: skip
    companion: dict[str, Any] = {"id": "c", "match": companion_match | {session_field: True},
                                 "action": action, "reason": "r"}  # fmt: skip
    for key, value in (("platform", allow_platform),):
        if value is not None:
            allow[key] = value
    for key, value in (("tool", companion_tool), ("platform", companion_platform)):
        if value is not None:
            companion[key] = value
    if checks._companion_gap(rule(companion), rule(allow), session_field) is not None:
        event("not a companion")
        return
    event("a companion")
    judge = checks.Judge(yaml.safe_dump({"version": 1, "rules": unshared([allow, companion])}))
    session = policycli._test_session(session_field == TAINTED_FIELD, session_field == MARKED_FIELD)
    for machine in checks.MACHINES:
        for command_text in _COMMANDS:
            verdict = judge.verdict(machine, "Bash", {"command": command_text}, session=session)
            assert not (verdict.decision == "allow" and "a" in verdict.rule_ids), (
                machine,
                command_text,
                allow,
                companion,
            )


@pytest.mark.windows
def test_powershell_npm_test_asks_after_untrusted_content_once_written() -> None:
    from boundkeep.evalkit.runner import ps_helper_ready

    if not ps_helper_ready():
        pytest.skip("the PowerShell parser helper did not start")
    allow = NPM_ALLOW | {"tool": ["Bash", "PowerShell"]}
    prop = make([allow, ASK_TAINTED, ASK_MARKED], ALL_TESTS)
    report = checks.check(MINI, prop, source="t", ps_ready=True, note="n")
    assert report.refused  # the review's case: companions for Bash only
    prop = make([allow, *companions(tool=["Bash", "PowerShell"])], ALL_TESTS)
    report = checks.check(MINI, prop, source="t", ps_ready=True, note="n")
    assert not report.refused, report.findings
    assert report.new_text is not None
    judge = checks.Judge(report.new_text)
    for tainted, marked in ((True, False), (False, True)):
        verdict = judge.verdict(
            "windows",
            "PowerShell",
            {"command": "npm test"},
            session=policycli._test_session(tainted, marked),
        )
        assert verdict.decision == "ask", (tainted, marked, verdict)
    assert judge.verdict("windows", "PowerShell", {"command": "npm test"}).decision == "allow"


# --------------------------------------------------------------------------- R45-2


def test_a_proposal_written_as_check_11_asks_gets_no_shadowed_or_conflict() -> None:
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], ALL_TESTS)
    assert not report.refused, report.findings
    assert codes(report, "warn") == {"allow-repo-code"}, report.findings
    (note,) = findings(report, "companion")
    assert note == (
        "rule 'allow-npm-test' does not allow after untrusted content: "
        "'ask-npm-test-after-untrusted' in a session that read untrusted content, "
        "'ask-npm-test-in-marked-project' in a project a session that read untrusted content "
        "wrote to"
    )


def test_on_the_default_policy_too() -> None:
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], ALL_TESTS, policy=default_policy_text())
    assert not report.refused, report.findings
    assert codes(report, "warn") == {"allow-repo-code"}, report.findings


# the small policy with the default policy's kind of ask rules (programs only) for npm
MINI_WITH_ASKS = MINI.replace(
    "tests:\n",
    "  - id: ask-js-after-untrusted\n    tool: [Bash, PowerShell]\n    match:\n"
    "      program: [npm, pnpm]\n      session_read_untrusted: true\n    action: ask\n"
    '    reason: "untrusted content"\n'
    "  - id: ask-js-in-marked-project\n    tool: [Bash, PowerShell]\n    match:\n"
    "      program: [npm, pnpm]\n      project_written_after_untrusted: true\n    action: ask\n"
    '    reason: "marked project"\n'
    "tests:\n",
    1,
)


def test_companions_the_policy_already_has_do_not_make_the_proposals_own_redundant() -> None:
    # the policy already asks for npm in both situations: the proposal's own two ask rules
    # change no verdict, but they are companions too, so no no-change / shadowed
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], ALL_TESTS, policy=MINI_WITH_ASKS)
    assert not report.refused, report.findings
    assert codes(report, "warn") == {"allow-repo-code"}, report.findings
    assert report.companion_ids["allow-npm-test"] == {
        "ask-npm-test-after-untrusted",
        "ask-npm-test-in-marked-project",
        "ask-js-after-untrusted",
        "ask-js-in-marked-project",
    }
    (note,) = findings(report, "companion")
    assert "'ask-npm-test-after-untrusted' in a session" in note
    assert "'ask-npm-test-in-marked-project' in a project" in note
    assert "already in the policy" not in note
    # without its own, the policy's rules are named
    report = run([NPM_ALLOW], NPM_TESTS, policy=MINI_WITH_ASKS)
    assert not report.refused, report.findings
    (note,) = findings(report, "companion")
    assert "'ask-js-after-untrusted' (already in the policy) in a session" in note


def test_an_allow_overruled_by_another_rule_is_still_shadowed() -> None:
    tests = [*ALL_TESTS, bash("npm test && cat .env", "deny")]
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED], tests)
    # spec revision 52 (review R51-14 of revision 51): the deny is no-secret-read's on ``cat .env``,
    # another command of the line, so it does not overrule ``npm test`` (revision 46 counted it);
    # a rule on the allow's own action still is shadowed, see test_m4_rev52_review_fixes
    assert findings(report, "shadowed") == [], report.findings
    assert "conflict" not in codes(report, "warn")


def test_two_other_new_rules_that_disagree_are_still_a_conflict() -> None:
    curl_ask = CURL_DENY | {"id": "ask-curl-s", "action": "ask", "reason": "r",
                            "match": {"program": "curl", "flags_any": ["-s"]}}  # fmt: skip
    tests = [
        *ALL_TESTS,
        *CURL_TESTS,
        bash("curl -s a.example", "deny"),
        bash("curl -s b.example", "deny"),
    ]
    report = run([NPM_ALLOW, ASK_TAINTED, ASK_MARKED, CURL_DENY, curl_ask], tests)
    (conflict,) = findings(report, "conflict")
    assert conflict.startswith("new rules deny-curl, ask-curl-s disagree (ask, deny)")


# --------------------------------------------------------------------------- O-2

BLOCK = MINI.replace(
    '  - { tool: Bash, input: { command: "git push" }, expect: gray }',
    '  - tool: Bash\n    input: { command: "git push" }\n    expect: |-\n      gray\n'
    "    platform: [posix]",
)
GIT_PUSH_DENY = {
    "id": "deny-git-push",
    "tool": ["Bash"],
    "match": {"program": "git", "subcommand": "push"},
    "action": "deny",
    "reason": "no push",
}
GIT_PUSH_TESTS = [
    bash("git push", "deny"),
    bash("git push -f", "deny"),
    bash("git push origin x", "deny"),
    bash("git status", "allow"),
    bash("git log", "gray"),
    bash("ls", "gray"),
]


@pytest.mark.parametrize("style", ["|-", ">-"])  # '|' and '>' keep the line break: no verdict
def test_a_block_scalar_expect_is_refused_by_name(style: str) -> None:
    policy = BLOCK.replace("expect: |-", f"expect: {style}")
    assert parse_policy_text(policy, home="/home/x").tests[3].expect == "gray"
    report = run([GIT_PUSH_DENY], GIT_PUSH_TESTS, policy=policy)
    (message,) = findings(report, "merge")
    assert message.startswith(
        f"existing test #4 writes its expect as a block scalar ('{style[0]}' and the value on the "
        "next line): write it on one line, as 'expect: gray',"
    )
    assert "cannot be read" not in message
    assert report.new_text is None


def test_a_rewritten_text_that_does_not_read_is_not_called_the_users_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(writer, "_replace_expects", lambda text, *_a, **_k: text + "  - [\n")
    with pytest.raises(writer.MergeError) as caught:
        writer.merge_text(MINI, [], [], note="n", expect_updates={3: "deny"})
    assert str(caught.value).startswith("the policy with the rewritten expect values cannot be")
    assert str(caught.value).endswith("your file is unchanged")


def test_a_merged_policy_that_does_not_load_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    real = writer.merge_text
    monkeypatch.setattr(writer, "merge_text",
                        lambda *a, **k: real(*a, **k) + "unknown_key: 1\n")  # fmt: skip
    report = run([CURL_DENY], CURL_TESTS)
    (message,) = findings(report, "merge")
    assert message.startswith(
        "with the proposal added, the policy does not load (your file is unchanged): "
    )


# --------------------------------------------------------------------------- R45-3


def test_the_comments_and_the_history_share_one_time(
    env: Env,  # noqa: F811 - the fixture
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    times: dict[str, list[float | None]] = {"note": [], "now": []}
    real_note, real_now = command._note, writer._now

    def note(source: str, when: float | None = None) -> str:
        times["note"].append(when)
        return real_note(source, when)

    def now(when: float | None = None) -> tuple[str, str]:
        times["now"].append(when)
        return real_now(when)

    monkeypatch.setattr(command, "_note", note)
    monkeypatch.setattr(writer, "_now", now)
    env.answers.append("yes")
    code, _out, err = env.run("check", proposal_file(env, [CURL_DENY], CURL_TESTS), "--apply")
    assert code == 0, err
    assert times["note"][0] is None  # the check's own note: now
    written_at = times["note"][-1]
    assert written_at is not None
    assert times["now"] == [written_at]
    (entry,) = writer.read_history(str(env.home))
    stamp = entry.ts[:16].replace("T", " ")  # YYYY-MM-DD HH:MM
    assert f"added by 'boundkeep policy' {stamp}, from" in env.policy.read_text("utf-8")


# --------------------------------------------------------------------------- R45-5


def test_a_test_is_listed_once_and_more_counts_tests() -> None:
    looser = [bash(c, "deny") for c in ("git status", "git status -s", "git status --short",
                                        "git status -b", "git status .", "git status src",
                                        "git status -uno")]  # fmt: skip
    report = run([CURL_DENY], [*CURL_TESTS[:4], *looser, bash("echo curl", "gray")])
    messages = findings(report, "test-expect-looser")
    assert len(messages) == 6, messages
    assert messages[-1] == "and 2 more such tests"
    assert all(" on windows" not in m and " on posix" not in m for m in messages)
    assert messages[0].startswith('proposed test #5 (Bash {"command": "git status"}): ')


def run_on(index: int, machine: Platform, got: str) -> checks.Run:
    return checks.Run(index=index, new=True, machine=machine, tool="Bash", shown="x",
                      expect="deny", got=got, outcome="corrected")  # fmt: skip


def test_machines_are_named_only_where_they_differ() -> None:
    runs = [run_on(1, "windows", "allow"), run_on(2, "windows", "gray"),
            run_on(1, "posix", "gray"), run_on(2, "posix", "gray")]  # fmt: skip
    once = checks._once_per_test(runs, {1: 2, 2: 2})
    assert [(r.index, r.got, where) for r, where in once] == [
        (1, "allow", " on windows"),
        (1, "gray", " on posix"),
        (2, "gray", ""),
    ]
    # a test skipped on one machine (no parser) is not named by machine
    assert [
        where for _, where in checks._once_per_test([run_on(3, "windows", "gray")], {3: 1})
    ] == [""]
    # (revision 48: the first five TESTS with all their lines, and how many tests are left)
    lines, more = checks._first_tests(checks._once_per_test(runs, {1: 2, 2: 2}))
    assert len(lines) == 3
    assert more == 0
