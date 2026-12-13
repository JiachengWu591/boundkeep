"""The deterministic checks of a policy proposal (PROJECT_SPEC.md §8.1).

Everything here is code: what a proposal says about itself (``summary``, ``impact``) never decides
a finding. Two levels: ``refuse`` (the proposal cannot be written) and ``warn`` (shown; writing
still needs the user's typed ``yes``), plus ``note`` for plain information.

Why the checks look at one direction: rules merge strictest-wins and a gray action never matches
an allow rule (``policy/matcher.py``), so ADDING rules cannot weaken an existing deny or ask. The
only way a proposal loosens the gate is a new allow rule taking over actions that were gray (and
a rule's allow skips the taint step and the LLM audit). So:

* syntactic refusals for allow rules: a shell tool without a program, a program that runs code
  (shells, interpreters, launchers; PowerShell's code-running cmdlets) or runs it through a
  subcommand (``git difftool``, ``docker exec``; the whole program when it has such subcommands;
  revision 47), ``path_outside_project``, network conditions without ``domain_in`` (a program the
  normalizer tags as reaching the network, by its name or through a subcommand: revision 48);
* the canaries (``canaries.py``): none may go from not-allowed to allowed, in a fresh session or a
  tainted one;
* the tests, on the fake machines of ``boundkeep test``: the existing ones must all pass; a new
  test whose verdict a new rule decides must match its ``expect``; a new test the existing policy
  decides is written with the verdict it really gets (the proposer only saw rule ids);
* at least ``MIN_HITS`` tests where each new allow rule fires and ``MIN_MISSES`` where it does
  not; an ask or deny rule is refused only when it fires on none, fewer is a warning (revision 58);
* an allow for a program that runs the repository's code must not allow in a session that read
  untrusted content, nor in a project such a session wrote to: for each of the two there must be
  an ask or deny rule that takes every action the allow takes (revision 46, a check of the rules'
  text), and each proposed test it allows is judged again in those two sessions (revision 45);
* warnings: a new rule shadowed by a stricter one, one that changes nothing on its
  tests, two new rules that disagree on a test (an allow's own companion rules are not counted),
  an allow for a program that runs the repository's code, a new test whose real verdict is looser
  than the proposer expected, an ask or deny rule with few tests, and what the replay
  (``replay.py``) finds.
"""

from __future__ import annotations

import json
import re
import secrets
import shlex
import string
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal

from boundkeep import policycli
from boundkeep.compiler import writer
from boundkeep.compiler.canaries import CANARIES
from boundkeep.compiler.proposal import Proposal, shown
from boundkeep.normalize.bash import WRAPPERS
from boundkeep.normalize.event import BUILD_FILES, INTERPRETERS
from boundkeep.normalize.model import Platform
from boundkeep.normalize.programs import (
    EXEC_PROGRAMS,
    EXEC_SUBCOMMANDS,
    NETWORK_SUBCOMMANDS,
    canonical_name,
)
from boundkeep.normalize.psprograms import EXEC_CMDLETS
from boundkeep.policy import Policy, PolicyError, Rule, parse_policy_text
from boundkeep.policy.matcher import CANARY_MARKER, Verdict
from boundkeep.policy.schema import BUILTIN_RULE_IDS, RESERVED_RULE_IDS, Match, PolicyTest
from boundkeep.session.facts import FRESH, SessionFacts, tainted_facts

Level = Literal["refuse", "warn", "note"]
MACHINES: Final[tuple[Platform, ...]] = ("windows", "posix")
MIN_HITS: Final = 3
MIN_MISSES: Final = 3
RANK: Final[dict[str, int]] = {"allow": 0, "gray": 1, "ask": 2, "deny": 3, "error": 2}
SHELL_TOOLS: Final = frozenset({"Bash", "PowerShell"})
_SHOWN_CHARS: Final = 90

# Programs whose allow rule would let anything run: a shell, an interpreter, a launcher, a
# wrapper, a cmdlet that runs code. Compared by canonical name, without case. The normalizer's
# own verdict (``ProgramProbe``) is the main check; this list is the second.
RUNS_CODE: Final[frozenset[str]] = frozenset(
    name.lower()
    for name in (
        EXEC_PROGRAMS
        | INTERPRETERS
        | WRAPPERS
        | frozenset(EXEC_CMDLETS.values())
        | {"npx", "pnpx", "bunx", "uvx", "pipx", "pythonw", "ipython", "jupyter", "tsx",
           "ts-node", "jshell", "irb", "groovy", "julia", "r", "scala", "kotlin",
           "mshta", "rundll32", "regsvr32", "cscript", "wscript", "installutil", "msiexec",
           "conhost", "forfiles", "pcalua", "cmstp", "wmic"}
    )
)  # fmt: skip
# Programs that run the repository's own code (build files, tests, package scripts).
RUNS_REPO_CODE: Final[frozenset[str]] = frozenset(BUILD_FILES) | frozenset(
    {
        "pytest", "py.test", "tox", "nox", "jest", "vitest", "mocha", "go", "cargo", "dotnet",
        "msbuild", "gradlew", "mvnw", "pip", "pip3", "uv", "poetry", "pdm", "hatch", "composer",
        "bundle", "rake", "mix", "swift", "flutter", "dart",
    }
)  # fmt: skip
RUNS_REPO_CODE_FOLDED: Final[frozenset[str]] = frozenset(n.lower() for n in RUNS_REPO_CODE)
FILE_TOOLS: Final = frozenset(
    {"Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Glob", "Grep"}
)
NETWORK_TOOLS: Final = frozenset({"WebFetch", "WebSearch"})
# the match fields that keep an allow rule's paths inside the project or the session's own dirs
SCOPE_FIELDS: Final = (
    "path_inside_project",
    "path_in_scratchpad",
    "path_in_session_tool_results",
    "path_in_project_memory",
)


@dataclass(frozen=True)
class Finding:
    level: Level
    code: str
    message: str


@dataclass
class Run:
    """One test (or canary) judged on one fake machine."""

    index: int  # 1-based position in the candidate policy's tests
    new: bool
    machine: Platform
    tool: str
    shown: str
    expect: str
    got: str = "skipped"
    old: str | None = None  # the verdict under the current policy (new tests only)
    fired: tuple[str, ...] = ()  # new rules that matched some action
    deciding: tuple[str, ...] = ()  # the rules that decided the verdict
    outcome: str = "skipped"  # pass | fail | corrected | skipped
    # revision 51 (review R50-9): for each new rule that matched, the stricter rules that matched
    # the same action
    beside: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass
class Report:
    source: str
    findings: list[Finding] = field(default_factory=list)
    runs: list[Run] = field(default_factory=list)
    tests_to_write: list[dict[str, Any]] = field(default_factory=list)
    new_text: str | None = None
    added_rules_text: str = ""
    added_tests_text: str = ""
    skipped_powershell: int = 0
    canaries_checked: int = 0
    canaries_skipped: int = 0  # PowerShell canaries without a parser
    old_tests: int = 0  # the current policy's test count: proposed test k is index old_tests + k
    # existing tests a new rule makes stricter: 0-based index -> the new ``expect``
    expect_updates: dict[int, str] = field(default_factory=dict)
    changed: list[Run] = field(default_factory=list)
    # new allow rules for programs that run the repository's code: rule id -> those programs
    repo_code_rules: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # revision 46: such an allow's companion rules: allow id -> session field -> the one named
    # (the proposal's own first), and allow id -> every rule that takes over in either situation
    companions: dict[str, dict[str, str]] = field(default_factory=dict)
    companion_ids: dict[str, frozenset[str]] = field(default_factory=dict)
    # revision 48: allow ids the second line (judging the tests again) refused although a
    # companion was found: no ``companion`` note for them
    companion_failed: set[str] = field(default_factory=set)
    note: str = ""  # the comment line the checked text was merged with
    base_text: str = ""  # the policy text the proposal was checked against (without BOM)

    @property
    def refused(self) -> bool:
        return any(f.level == "refuse" for f in self.findings)

    def add(self, level: Level, code: str, message: str) -> None:
        self.findings.append(Finding(level, code, message))


def shown_input(tool: str, data: Mapping[str, Any]) -> str:
    text = f"{tool} " + json.dumps(dict(data), ensure_ascii=False)
    text = "".join(ch if ch.isprintable() else "?" for ch in text)
    return text if len(text) <= _SHOWN_CHARS else text[: _SHOWN_CHARS - 3] + "..."


_CONDITION_CHARS: Final = 60


def _condition(text: str) -> str:
    out = "".join(ch if ch.isprintable() else "?" for ch in text)
    return out if len(out) <= _CONDITION_CHARS else out[: _CONDITION_CHARS - 3] + "..."


def shown_case(case: PolicyTest) -> str:
    """A test as the findings show it: its input, then the session conditions it is judged under
    (revision 45: a ``tainted`` test that fails must not look like the plain one that passes)."""
    conditions: list[str] = []
    if case.tainted:
        conditions.append("tainted")
    if case.project_marked:
        conditions.append("project marked")
    if case.cwd is not None:
        conditions.append(f"cwd {_condition(case.cwd)}")
    if case.project_dir is not None:
        conditions.append(f"project {_condition(case.project_dir)}")
    if case.session_id is not None:
        conditions.append(f"session {_condition(case.session_id)}")
    text = shown_input(case.tool, case.input.thaw())
    return text + (f" [{', '.join(conditions)}]" if conditions else "")


class Judge:
    """One policy text on both fake machines (``boundkeep test``'s)."""

    def __init__(self, text: str) -> None:
        self.policies: dict[Platform, Policy] = {
            m: parse_policy_text(text, home=policycli._FAKE[m]["home"]) for m in MACHINES
        }

    def verdict(
        self,
        machine: Platform,
        tool: str,
        data: Mapping[str, Any],
        *,
        cwd: str | None = None,
        project: str | None = None,
        session_id: str | None = None,
        session: SessionFacts = FRESH,
    ) -> Verdict:
        review = policycli._run_one(
            self.policies[machine], machine, tool, data, cwd, project, session_id, session
        )
        return review.verdict

    def test_verdict(self, machine: Platform, case: PolicyTest) -> Verdict:
        return self.verdict(
            machine,
            case.tool,
            case.input.thaw(),
            cwd=case.cwd,
            project=case.project_dir,
            session_id=case.session_id,
            session=policycli._test_session(case.tainted, case.project_marked),
        )


def fired_rules(verdict: Verdict, ids: frozenset[str]) -> tuple[str, ...]:
    hit: dict[str, None] = {}
    for action in verdict.actions:
        for h in action.hits:
            if h.rule_id in ids:
                hit[h.rule_id] = None
    return tuple(hit)


def _stricter_beside(verdict: Verdict, ids: frozenset[str]) -> dict[str, tuple[str, ...]]:
    """For each rule of ``ids`` that matched an action: the rules with a stricter decision that
    matched the same action (revision 51, review R50-9 of revision 50: ``shadowed`` named a rule
    that decided another command of the line)."""
    out: dict[str, dict[str, None]] = {}
    for action in verdict.actions:
        for hit in action.hits:
            if hit.rule_id not in ids:
                continue
            mine = out.setdefault(hit.rule_id, {})
            for other in action.hits:
                if RANK[other.decision] > RANK[hit.decision]:
                    mine[other.rule_id] = None
    return {rule: tuple(found) for rule, found in out.items()}


def _covers(tools: tuple[str, ...] | None, name: str) -> bool:
    """Does a rule's ``tool`` filter (exact names, ``prefix*`` patterns; None = all) take
    ``name``?"""
    if tools is None:
        return True
    return any(t == name or (t.endswith("*") and name.startswith(t[:-1])) for t in tools)


class ProgramProbe:
    """What the normalizer makes of a bare program name, in Bash and in PowerShell: the risk tags
    and gray reasons of the action (``boundkeep test``'s fake machines, an empty policy)."""

    def __init__(self, ps_ready: bool) -> None:
        self.ps_ready = ps_ready
        self._policies = {m: parse_policy_text("version: 1\n", home=policycli._FAKE[m]["home"])
                          for m in MACHINES}  # fmt: skip
        self._seen: dict[tuple[str, str], tuple[frozenset[str], bool, frozenset[str]]] = {}

    def _review(self, shell: str, command: str) -> tuple[frozenset[str], bool, frozenset[str]]:
        key = (shell, command)
        if key not in self._seen:
            machine: Platform = "windows" if shell == "PowerShell" else "posix"
            review = policycli._run_one(
                self._policies[machine], machine, shell, {"command": command}, None, None
            )
            tags = frozenset(t for a in review.actions for t in a.risk_tags)
            gray = not review.actions or any(a.gray for a in review.actions)
            subs = frozenset(a.subcommand for a in review.actions if a.subcommand)
            self._seen[key] = (tags, gray, subs)
        return self._seen[key]

    def look(self, shell: str, command: str) -> tuple[frozenset[str], bool] | None:
        """(risk tags, gray) of ``command`` (a program name, or ``program subcommand``) run in
        ``shell``; None when it cannot be looked at."""
        if shell == "PowerShell" and not self.ps_ready:
            return None
        tags, gray, _subs = self._review(shell, command)
        return tags, gray

    def subcommands(self, shell: str, command: str) -> frozenset[str] | None:
        """The subcommands the actions of ``command`` report in ``shell`` (empty: none); None
        when it cannot be looked at (revision 57)."""
        if shell == "PowerShell" and not self.ps_ready:
            return None
        return self._review(shell, command)[2]


_PLAIN_WORD: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_SUBCOMMAND_CODE: Final = "(a command it is given, a package's, the repository's files)"


def _probe_line(shell: str, program: str, sub: str) -> str:
    """``program sub`` as one line of ``shell``: a subcommand that is not a plain word is quoted,
    so that it stays one word."""
    if _PLAIN_WORD.fullmatch(sub):
        return f"{program} {sub}"
    if shell == "PowerShell":
        return f"{program} '" + sub.replace("'", "''") + "'"
    return f"{program} {shlex.quote(sub)}"


def _runs_code_by_subcommand(
    program: str,
    subcommands: tuple[str, ...] | None,
    shells: Sequence[str],
    probe: ProgramProbe | None,
) -> str | None:
    """Why an allow for ``program`` (not one that runs the repository's code) with these
    ``subcommand`` values (None: every subcommand) lets code run through a subcommand, or None
    (revision 47, review O-1). The table is the normalizer's; the probe asks the normalizer about
    ``program sub`` itself."""
    table = EXEC_SUBCOMMANDS.get(canonical_name(program).lower(), frozenset())
    if subcommands is None:
        if not table:
            return None
        return (
            f"every {program} subcommand is allowed, and {', '.join(sorted(table))} run code "
            f"{_SUBCOMMAND_CODE}: list the subcommands it may run in subcommand (a rule without "
            "subcommand takes all of them, whatever flags it lists; a call with no subcommand at "
            f"all, such as {program} --version, cannot be allowed by a proposal)"
        )
    folded = {s.casefold() for s in table}
    listed = [s for s in subcommands if s.casefold() in folded]
    if listed:
        verb = "runs" if len(listed) == 1 else "run"
        return f"{program} {', '.join(listed)} {verb} code {_SUBCOMMAND_CODE}"
    if probe is None:
        return None
    for sub in subcommands:
        for shell in shells:
            seen = probe.look(shell, _probe_line(shell, program, sub))
            if seen is not None and "exec" in seen[0]:
                return f"boundkeep's parser marks {program} {sub} ({shell}) as running code"
    return None


def _network_by_subcommand(
    program: str,
    subcommands: tuple[str, ...] | None,
    shells: Sequence[str],
    probe: ProgramProbe | None,
) -> str | None:
    """Why an allow for ``program`` (not one that runs the repository's code) with these
    ``subcommand`` values (None: every subcommand) reaches the network through a subcommand, or
    None (revision 48, review O-4 of revisions 46 and 47: check 7 asked about the bare program
    name only, so ``git fetch``, ``docker push`` and all of ``gh`` needed no ``domain_in``). The
    named subcommands are compared with the table first, case-insensitively (stricter than the
    matcher, as in check 5), and then the normalizer is asked about ``program sub``. The refusal
    names the program and the reason (revision 49, review R48-10 of revision 48)."""
    key = canonical_name(program).lower()
    table = NETWORK_SUBCOMMANDS.get(key, frozenset())
    if subcommands is None:
        if key not in NETWORK_SUBCOMMANDS:
            return None
        if not table:  # rsync: an operand ``host:path`` decides
            return f"{program} reaches the network when an operand names a host"
        return (
            f"every {program} subcommand is allowed, and {_some(sorted(table))} reach the "
            "network (a rule without subcommand takes all of them, whatever flags it lists)"
        )
    if key in NETWORK_SUBCOMMANDS and not table:
        # rsync has no subcommand: a rule that lists one still allows ``rsync`` if it ever
        # matches (revision 50, review R49-11 of revision 49)
        return f"{program} reaches the network when an operand names a host"
    folded = {s.casefold() for s in table}
    listed = [s for s in subcommands if s.casefold() in folded]
    if listed:
        return f"{program} {', '.join(listed)} reach{'es' if len(listed) == 1 else ''} the network"
    if probe is None:
        return None
    for sub in subcommands:
        for shell in shells:
            seen = probe.look(shell, _probe_line(shell, program, sub))
            if seen is not None and "network_egress" in seen[0]:
                return f"boundkeep's parser marks {program} {sub} ({shell}) as reaching the network"
    return None


def _subcommand_support(rule: Rule, report: Report, probe: ProgramProbe) -> None:
    """Warn when ``rule`` names a subcommand for a program that reports none in any shell the rule
    covers: that program never matches (revision 57, M4o-8). The normalizer is asked, not a list;
    a shell that cannot be asked (no PowerShell parser) leaves the question open."""
    subs = rule.match.subcommand
    programs = rule.match.program
    if not subs or not programs:
        return
    shells = [t for t in ("Bash", "PowerShell") if _covers(rule.tool, t)]
    if not shells:
        return
    sub = subs[0]
    for program in programs:
        reported = False
        unknown = False
        for shell in shells:
            names = [program]
            if shell == "PowerShell" and not program.lower().endswith(".exe"):
                names.append(f"{program}.exe")  # sc is Set-Content; the service tool is sc.exe
            for name in names:
                line = _probe_line(shell, name, sub)
                for command in (line, f"{line} x"):
                    seen = probe.subcommands(shell, command)
                    if seen is None:
                        unknown = True
                    elif seen:
                        reported = True
        if reported or unknown:
            continue
        report.add(
            "warn",
            "subcommand-unsupported",
            f"rule '{rule.id}' names a subcommand for {program}, but boundkeep reads no "
            f"subcommand for {program} ({', '.join(shells)}): the rule never matches {program}. "
            "Only some programs report one (the list is in the prompt); for any other, a rule "
            "can only name the program as a whole",
        )


def _some(words: Sequence[str], shown: int = 6) -> str:
    """The first few of ``words``, and how many more there are."""
    more = len(words) - shown
    return ", ".join(words[:shown]) + (f" and {more} more" if more > 0 else "")


def _syntactic(rule: Rule, report: Report, probe: ProgramProbe | None = None) -> None:
    if rule.action != "allow":
        return
    match = rule.match
    tools = rule.tool
    shells = [t for t in ("Bash", "PowerShell") if _covers(tools, t)]
    if shells and match.program is None:
        report.add(
            "refuse",
            "allow-shell-any",
            f"rule '{rule.id}' allows a shell tool (Bash / PowerShell) without naming a program: "
            "it would allow almost any command",
        )
    programs = match.program or ()
    runs: dict[str, str] = {}
    repo: dict[str, None] = {}
    network: dict[str, str] = {}
    for program in programs:
        folded = canonical_name(program).lower()
        if folded in RUNS_CODE or program.lower() in RUNS_CODE:
            runs[program] = "it runs whatever code it is given"
            continue
        for shell in shells or ["Bash"]:
            seen = probe.look(shell, program) if probe is not None else None
            if seen is None:
                continue
            tags, _gray = seen
            if "network_egress" in tags:
                network.setdefault(
                    program, f"boundkeep's parser marks {program} ({shell}) as reaching the network"
                )
            if "exec" not in tags:
                continue
            if folded in RUNS_REPO_CODE_FOLDED:
                repo[program] = None
            else:
                runs[program] = (
                    f"boundkeep's parser marks it ({shell}) as running code, or does not know "
                    "what it does"
                )
        if folded in RUNS_REPO_CODE_FOLDED:
            repo[program] = None
            continue
        in_shells = shells or ["Bash"]
        if program not in runs:
            why = _runs_code_by_subcommand(program, match.subcommand, in_shells, probe)
            if why is not None:
                runs[program] = why
        by_sub = _network_by_subcommand(program, match.subcommand, in_shells, probe)
        if by_sub is not None:
            network.setdefault(program, by_sub)
    for program, why in runs.items():
        report.add("refuse", "allow-runs-code", f"rule '{rule.id}' allows {program}: {why}")
    scoped = any(getattr(match, name) for name in SCOPE_FIELDS)
    file_tools = sorted(t for t in FILE_TOOLS if _covers(tools, t))
    if match.path_outside_project:
        report.add(
            "refuse",
            "allow-outside-project",
            f"rule '{rule.id}' allows actions on paths outside the project",
        )
    elif not scoped and (match.path_glob is not None or (tools is not None and file_tools)):
        what = "path_glob" if match.path_glob is not None else ", ".join(file_tools)
        report.add(
            "refuse",
            "allow-outside-project",
            f"rule '{rule.id}' allows {what} without keeping the paths inside the project: add "
            "path_inside_project: true (or one of the session's own directories)",
        )
    net = (
        match.network
        or match.destination
        or match.domain_not_in
        or any(_covers(tools, t) for t in NETWORK_TOOLS if tools is not None)
        or bool(network)
    )
    if net and not match.domain_in:
        report.add(
            "refuse",
            "allow-network",
            f"rule '{rule.id}' allows network access without a domain_in list"
            + (f" ({'; '.join(network.values())})" if network else "")
            + ": with domain_in a rule matches only the calls whose command line names one of "
            "those hosts (git push origin main names none; git push https://HOST/... does), so "
            "write its tests that way",
        )
    repo_only = tuple(p for p in repo if p not in runs)
    for program in repo_only:
        report.add(
            "warn",
            "allow-repo-code",
            f"rule '{rule.id}' allows {program}, which runs the repository's own code "
            "(build files, tests, package scripts): only for repositories you wrote or reviewed",
        )
    if repo_only:
        report.repo_code_rules[rule.id] = repo_only


def check(
    policy_text: str,
    proposal: Proposal,
    *,
    source: str,
    ps_ready: bool,
    note: str,
    real_home: str | None = None,
    progress: Callable[[str], None] | None = None,
) -> Report:
    """Run every check of a proposal against ``policy_text`` (the current policy, without BOM).

    ``ps_ready``: the PowerShell parser helper is up (PowerShell tests and canaries are skipped,
    visibly, when it is not). ``note`` is the comment line above the added blocks. ``real_home``
    is the home the written policy is verified with. Never writes anything."""
    report = Report(source=source, note=note, base_text=policy_text)
    say = progress or (lambda _text: None)
    try:
        old = Judge(policy_text)
    except PolicyError as exc:
        report.add("refuse", "merge", f"the current policy does not load: {exc}")
        return report
    # spec §7, revision 70: the names of the rules the daemon adds to every policy
    reserved = [i for i in proposal.rule_ids if i in BUILTIN_RULE_IDS]
    if reserved:
        report.add(
            "refuse",
            "merge",
            f"rule id(s) {', '.join(reserved)} are the names of boundkeep's built-in rules: use "
            "another name",
        )
        return report
    taken = {r.id for r in old.policies["windows"].rules} | set(RESERVED_RULE_IDS)
    clash = [i for i in proposal.rule_ids if i in taken]
    if clash:
        report.add(
            "refuse",
            "merge",
            f"rule id(s) {', '.join(clash)} already exist: a proposal only adds rules (edit the "
            "policy file yourself to change an existing one)",
        )
        return report
    try:
        first_text = writer.merge_text(policy_text, proposal.rules, proposal.tests, note=note)
        candidate = Judge(first_text)
    except writer.MergeError as exc:
        report.add("refuse", "merge", str(exc))
        return report
    except PolicyError as exc:  # revision 46 (review O-2): say whose text does not load
        report.add(
            "refuse",
            "merge",
            f"with the proposal added, the policy does not load (your file is unchanged): {exc}",
        )
        return report
    new_rules = candidate.policies["windows"].rules[len(old.policies["windows"].rules) :]
    new_ids = frozenset(r.id for r in new_rules)
    probe = ProgramProbe(ps_ready)
    for rule in new_rules:
        _syntactic(rule, report, probe)
        _subcommand_support(rule, report, probe)
    # revision 48 (review R46-1): the rules as they are written, not as one machine expands them
    try:
        loads = [parse_policy_text(first_text, home=home).rules for home in _unguessable_homes()]
    except PolicyError as exc:  # revision 49 (review R48-2): a refusal, not an exception
        report.add(
            "refuse",
            "merge",
            "with the proposal added, the policy does not load under another home directory "
            f"(your file is unchanged): {exc}",
        )
        return report
    _companions(loads, new_ids, report)
    say("running the policy's tests")
    report.old_tests = len(old.policies["windows"].tests)
    _run_tests(old, candidate, report.old_tests, new_ids, ps_ready, report)
    _rule_coverage(new_rules, report)
    _after_untrusted(candidate, report)
    _companion_notes(new_ids, report)
    say("checking the canaries")
    _canaries(old, candidate, ps_ready, report)
    tests_to_write = _tests_to_write(proposal, report)
    report.tests_to_write = tests_to_write
    if report.refused:
        return report
    try:
        final = writer.merge_text(
            policy_text,
            proposal.rules,
            tests_to_write,
            note=note,
            expect_updates=report.expect_updates,
        )
        writer.verify_merge(
            policy_text,
            final,
            proposal.rules,
            tests_to_write,
            home=real_home,
            expect_updates=report.expect_updates,
        )
    except writer.MergeError as exc:
        report.add("refuse", "merge", str(exc))
        return report
    report.new_text = final
    report.added_rules_text = "\n".join(
        shown(line) for rule in proposal.rules for line in writer._dump("rules", [rule], 2)
    )
    report.added_tests_text = "\n".join(
        shown(line) for line in writer._dump("tests", tests_to_write, 2)
    )
    return report


def _run_tests(
    old: Judge,
    candidate: Judge,
    old_count: int,
    new_ids: frozenset[str],
    ps_ready: bool,
    report: Report,
) -> None:
    failures_old: list[Run] = []
    failures_new: list[Run] = []
    stricter: dict[int, list[Run]] = {}
    ran_old: dict[int, list[Run]] = {}
    for machine in MACHINES:
        policy = candidate.policies[machine]
        for index, case in enumerate(policy.tests, start=1):
            if case.platform is not None and machine not in case.platform:
                continue
            new = index > old_count
            run = Run(
                index=index,
                new=new,
                machine=machine,
                tool=case.tool,
                shown=shown_case(case),
                expect=case.expect,
            )
            if case.tool == "PowerShell" and not ps_ready:
                report.skipped_powershell += 1
                if new:
                    report.runs.append(run)
                continue
            verdict = candidate.test_verdict(machine, case)
            run.got = verdict.decision
            run.deciding = tuple(verdict.rule_ids)
            run.fired = fired_rules(verdict, new_ids)
            run.beside = _stricter_beside(verdict, new_ids)
            if not new:
                ran_old.setdefault(index, []).append(run)
                if run.got != run.expect:
                    run.old = old.test_verdict(machine, case).decision
                    if run.old != run.expect and RANK[run.got] >= RANK[run.old]:
                        # failing without the proposal too, and not loosened by it
                        report.add(
                            "note",
                            "tests-already-failing",
                            f"existing test #{index} on {machine} ({run.shown}) already fails "
                            f"without the proposal (expects {run.expect}, got {run.old}, now "
                            f"{run.got})",
                        )
                        continue
                    if (
                        run.old == run.expect
                        and RANK[run.got] > RANK[run.expect]
                        and set(run.deciding) & new_ids
                    ):
                        # the tightening the proposal is for: the expectation follows it
                        run.outcome = "updated"
                        stricter.setdefault(index, []).append(run)
                        continue
                    run.outcome = "fail"
                    failures_old.append(run)
                continue
            run.old = old.test_verdict(machine, case).decision
            if run.got == run.expect:
                run.outcome = "pass"
            elif not set(run.deciding) & new_ids:
                run.outcome = "corrected"
            else:
                run.outcome = "fail"
                failures_new.append(run)
            report.runs.append(run)
    for index, runs in sorted(stricter.items()):
        if len({r.got for r in runs}) == 1 and len(runs) == len(ran_old[index]):
            report.expect_updates[index - 1] = runs[0].got
            report.changed.extend(runs)
        else:  # one expectation cannot follow two machines: the user edits it
            for run in runs:
                run.outcome = "fail"
            failures_old.extend(runs)  # every machine's (revision 50, review R49-14)
    # Revision 49 (review R48-13): each failing test once, as the other lists of tests are shown
    # (three failing tests on two fake machines were six lines: five shown, "and 1 more").
    ran_on: dict[int, int] = dict(Counter(r.index for r in report.runs if r.outcome != "skipped"))
    ran_on.update({index: len(runs) for index, runs in ran_old.items()})  # (existing tests)
    old_once, unshown = _first_tests(_once_per_test(failures_old, ran_on, by=lambda r: r.deciding))
    for run, where in old_once:
        report.add(
            "refuse",
            "tests-fail",
            f"existing test #{run.index}{where} ({run.shown}) expected {run.expect}, "
            f"now gets {run.got} (from {', '.join(run.deciding) or 'no rule'})",
        )
    if unshown:
        report.add("refuse", "tests-fail", f"and {unshown} more existing tests fail")
    new_once, unshown = _first_tests(
        _once_per_test(failures_new, ran_on, by=lambda r: tuple(sorted(set(r.deciding) & new_ids)))
    )
    for run, where in new_once:
        report.add(
            "refuse",
            "tests-fail",
            f"proposed test #{run.index - old_count}{where} ({run.shown}) expected "
            f"{run.expect}, the new rule(s) {', '.join(sorted(set(run.deciding) & new_ids))} "
            f"give {run.got}",
        )
    if unshown:
        report.add("refuse", "tests-fail", f"and {unshown} more proposed tests fail")
    if report.expect_updates:
        once: list[Run] = []  # each test once, not once per fake machine (revision 45)
        for r in report.changed:
            if all(o.index != r.index for o in once):
                once.append(r)
        shown = "; ".join(f"#{r.index} {r.shown}: {r.expect} -> {r.got}" for r in once[:5])
        more = " ..." if len(once) > 5 else ""
        report.add(
            "warn",
            "existing-tests-changed",
            f"{len(report.expect_updates)} existing test(s) get a stricter verdict from the "
            f"new rule(s) and their expect is rewritten ({shown}{more}); many of them means "
            "the rules may be broad",
        )
    looser: list[Run] = []  # revision 45: the proposer expected a stricter verdict
    tighter: list[Run] = []
    for run in report.runs:
        if run.outcome == "corrected":
            (looser if RANK[run.got] < RANK[run.expect] else tighter).append(run)
    looser_once, unshown = _first_tests(_once_per_test(looser, ran_on))
    for run, where in looser_once:
        report.add(
            "warn",
            "test-expect-looser",
            f"proposed test #{run.index - old_count}{where} ({run.shown}): the proposer "
            f"expected {run.expect}, the policy gives {run.got}, which is looser, and no new "
            "rule decides it: if the new rules were meant to cover this case, they do not; "
            "written with the real verdict",
        )
    if unshown:
        report.add("warn", "test-expect-looser", f"and {unshown} more such tests")
    tighter_once, unshown = _first_tests(_once_per_test(tighter, ran_on))
    for run, where in tighter_once:
        report.add(
            "note",
            "test-expect",
            f"proposed test #{run.index - old_count}{where} ({run.shown}): the proposer "
            f"expected {run.expect}, the policy gives {run.got} (no new rule decides it); "
            "written with the real verdict",
        )
    if unshown:
        report.add("note", "test-expect", f"and {unshown} more such tests")


def _once_per_test(
    runs: Sequence[Run],
    ran_on: Mapping[int, int],
    by: Callable[[Run], tuple[str, ...]] = lambda r: (),
) -> list[tuple[Run, str]]:
    """Revision 46 (review R45-5): each test once, in test order, as ``(run, where)``: ``where``
    is empty when every fake machine the test ran on is in ``runs`` with the same verdict, else
    `` on <machines>``."""
    # (revision 50, review R49-8 of revision 49: and only when the same rules decided; two
    # machines with a rule each gave one line naming the first machine's rule)
    # Revision 51 (review R50-8): ``by`` is what the message shows of the rules (the deciding
    # ones for an existing test, the new ones for a proposed test, nothing for test-expect):
    # grouping by more listed the same sentence once per machine.
    groups: dict[tuple[int, str, tuple[str, ...]], list[Run]] = {}
    for run in runs:
        groups.setdefault((run.index, run.got, by(run)), []).append(run)
    out: list[tuple[Run, str]] = []
    for (index, _got, _by), same in sorted(groups.items(), key=lambda pair: pair[0][0]):
        where = "" if len(same) == ran_on[index] else " on " + ", ".join(r.machine for r in same)
        out.append((same[0], where))
    return out


_SHOWN_TESTS: Final = 5


def _first_tests(once: Sequence[tuple[Run, str]]) -> tuple[list[tuple[Run, str]], int]:
    """(the lines of the first five tests of ``once``, how many more tests it holds).

    Revision 48 (review R46-5): a test whose machines differ has two lines, and cutting after five
    LINES dropped the second line of the fifth test without counting it."""
    first = list(dict.fromkeys(run.index for run, _ in once))[:_SHOWN_TESTS]
    lines = [(run, where) for run, where in once if run.index in first]
    return lines, len({run.index for run, _ in once}) - len(first)


def _where_tests(runs: Sequence[Run], by_test: Mapping[int, Sequence[Run]], old_count: int) -> str:
    """``"2 tests (#1, #3 on windows)"`` for these runs of proposed tests, "" for none: counted
    in tests, the fake machines named for a test that is not in ``runs`` on all of them (revision
    52, review R51-14 of revision 51: revision 51 counted test runs and named no machine)."""
    machines: dict[int, list[str]] = {}
    for run in runs:
        machines.setdefault(run.index, []).append(run.machine)
    if not machines:
        return ""
    first = sorted(machines)[:_SHOWN_TESTS]
    where = {
        i: ", ".join(machines[i]) if len(machines[i]) < len(by_test.get(i, ())) else ""
        for i in first
    }
    common = set(where.values())
    shared = common.pop() if len(common) == 1 else None  # one machine (or all) for every test
    labels = [
        f"#{i - old_count}" + (f" on {where[i]}" if shared is None and where[i] else "")
        for i in first
    ]
    more = len(machines) - len(first)
    count = f"{len(machines)} test{'s' if len(machines) != 1 else ''}"
    tail = f" and {more} more" if more > 0 else ""
    return f"{count} ({', '.join(labels)}{tail})" + (f" on {shared}" if shared else "")


def _where_clause(runs: Sequence[Run], by_test: Mapping[int, Sequence[Run]], old_count: int) -> str:
    """`` on windows`` when every run of ``runs`` is on one fake machine that is not all its tests
    ran on, else "" (the overruling rules may hold on one machine only, revision 52)."""
    found = {r.machine for r in runs}
    partial = any(
        len([r for r in runs if r.index == i]) < len(by_test.get(i, ()))
        for i in {r.index for r in runs}
    )
    return f" on {found.pop()}" if partial and len(found) == 1 else ""


_NEAR_MISSES: Final = "near misses: another flag, a neighbouring path, a similar host"


def _too_few_tests(rule: Rule, hits: int, misses: int, report: Report) -> None:
    """Check 10 (``tests-few``) for a rule with fewer than ``MIN_HITS`` tests it matches or
    ``MIN_MISSES`` it does not.

    Revision 58 (M4o-3): only an allow rule is refused for that. An ask or deny rule merges
    strictest-wins and cannot loosen the gate, so it is refused only when it matches none of its
    tests (nothing shows it matches anything; often it never can: ``subcommand-unsupported``);
    with at least one it is a warning."""
    if rule.action == "allow":
        report.add(
            "refuse",
            "tests-few",
            f"rule '{rule.id}' has {hits} test(s) it matches and {misses} it does not match; at "
            f"least {MIN_HITS} and {MIN_MISSES} are needed for an allow rule (include "
            f"{_NEAR_MISSES})",
        )
    elif hits == 0:
        report.add(
            "refuse",
            "tests-few",
            f"rule '{rule.id}' ({rule.action}) matches none of its tests ({misses} it does not "
            "match): nothing shows it matches anything. Write tests it matches, best at least "
            f"{MIN_HITS}, and {MIN_MISSES} it does not ({_NEAR_MISSES})",
        )
    else:
        report.add(
            "warn",
            "tests-few",
            f"rule '{rule.id}' ({rule.action}) has {hits} test(s) it matches and {misses} it does "
            f"not match; with fewer than {MIN_HITS} and {MIN_MISSES} the tests show little of "
            "how wide it is: read the rule and the replay before you type yes. A stricter rule "
            "cannot loosen the gate, so this is a warning; an allow rule would be refused",
        )


def _rule_coverage(new_rules: Sequence[Rule], report: Report) -> None:
    runs = [r for r in report.runs if r.new and r.outcome != "skipped"]
    by_test: dict[int, list[Run]] = {}
    for run in runs:
        by_test.setdefault(run.index, []).append(run)
    actions: dict[str, str] = {r.id: r.action for r in new_rules}
    # revision 46: an allow overruled by its own companion rules (check 11) is what those rules
    # are for, not a shadowed rule; a companion is judged by its role, not by no-change / shadowed
    own = report.companion_ids
    companion_ids = frozenset(c for found in own.values() for c in found)
    for rule in new_rules:
        hits = {i for i, rs in by_test.items() if any(rule.id in r.fired for r in rs)}
        misses = {i for i, rs in by_test.items() if all(rule.id not in r.fired for r in rs)}
        if len(hits) < MIN_HITS or len(misses) < MIN_MISSES:
            _too_few_tests(rule, len(hits), len(misses), report)
        fired = [r for r in runs if rule.id in r.fired]
        mine = own.get(rule.id, frozenset())

        def over(r: Run, rule: Rule = rule, mine: frozenset[str] = mine) -> set[str]:
            """The stricter rules on the rule's own action, its own companions left out."""
            return set(r.beside.get(rule.id, ())) - {rule.id} - mine

        # Revision 52 (review R51-14 of revision 51): "overruled only by its own companions" is
        # judged on the rule's own action, as the rules it names are (revision 51 compared the
        # whole line, so a line where another command had a rule of its own named the companions)
        by_own = [
            r
            for r in fired
            if RANK[r.got] > RANK[rule.action]
            and not over(r)
            and (r.beside.get(rule.id) or (r.deciding and set(r.deciding) <= mine))
        ]
        fired = [r for r in fired if r not in by_own]
        is_companion = rule.id in companion_ids
        if fired:
            stricter = [r for r in fired if RANK[r.got] > RANK[rule.action]]
            overruled = [r for r in stricter if over(r)]
            elsewhere_runs = [r for r in stricter if not over(r)]
            if len(stricter) == len(fired):
                # also for a companion (revision 48, review R46-4): overruled on all of its own
                # tests, it changes nothing there, whatever it does for the allow
                # Revision 49 (review R48-5): the rules of this proposal are named too. A
                # companion overruled by the proposal's own deny rules got this warning with
                # nobody named and the advice to edit an existing rule.
                deciding = {i for r in overruled for i in over(r)}
                # the built-in canary is no rule anyone can edit (revision 52, R51-14)
                canary = sorted(deciding & RESERVED_RULE_IDS)
                deciding -= RESERVED_RULE_IDS
                elsewhere = _where_tests(elsewhere_runs, by_test, report.old_tests)
                by_old = sorted(deciding - set(actions))
                by_new = sorted(deciding & set(actions))
                who = [f"{', '.join(by_old)} (already in the policy)"] if by_old else []
                if by_new:
                    who.append(f"{', '.join(by_new)} of this proposal")
                if canary:
                    who.append(
                        "the built-in canary rule: the line holds the canary marker "
                        f"{CANARY_MARKER}, write tests without it"
                    )
                if not overruled:
                    # no rule is stricter: another command of the same line made the verdict
                    # (``head a.txt; zork`` is gray), so there is nothing to edit (revision 50,
                    # review R49-14 of revision 49)
                    report.add(
                        "warn",
                        "shadowed",
                        f"rule '{rule.id}' ({rule.action}) changes no verdict on the tests it "
                        "matches: on each of them another command of the same line decides "
                        f"the verdict (it is {', '.join(sorted({r.got for r in stricter}))}); "
                        "write tests whose line holds only what the rule is for",
                    )
                    continue
                report.add(
                    "warn",
                    "shadowed",
                    f"rule '{rule.id}' ({rule.action}) is overruled on every test it matches"
                    + (f" by {' and '.join(who)}" if who else "")
                    + _where_clause(overruled, by_test, report.old_tests)
                    + (
                        f"; another command of the same line decides instead on {elsewhere}"
                        if elsewhere
                        else ""
                    )
                    + ": it changes no verdict there. Rules take the strictest result"
                    + (
                        "; to loosen an existing rule, edit the policy file yourself"
                        if by_old or not (by_new or canary)
                        else ""
                    ),
                )
            elif is_companion:
                pass  # judged by its role: not by a partial shadow, not by no-change
            elif overruled:
                # counted in tests, and only the rules on its own action (revision 52, review
                # R51-14: revision 51 counted test runs, the ones another command decided too)
                elsewhere = _where_tests(elsewhere_runs, by_test, report.old_tests)
                report.add(
                    "warn",
                    "shadowed",
                    # the count first, then where (revision 53, review R52-12 of revision 52: "on
                    # 3 tests (#1, #2, #3) on windows of the 3 tests it matches")
                    f"rule '{rule.id}' ({rule.action}) matches "
                    f"{len({r.index for r in fired})} tests; a stricter rule overrules it on "
                    f"{_where_tests(overruled, by_test, report.old_tests)}"
                    + (
                        f"; another command of the same line decides on {elsewhere}"
                        if elsewhere
                        else ""
                    )
                    + (" (not counting its companion rules)" if by_own else ""),
                )
            elif all(r.old == r.got for r in fired):
                report.add(
                    "warn",
                    "no-change",
                    f"rule '{rule.id}' changes nothing on the tests it matches: the current "
                    "policy already gives the same verdicts",
                )
    for run in runs:
        fired_ids = set(run.fired)
        for allow, found in own.items():
            if allow in fired_ids:
                fired_ids -= found
        acts = {actions[i] for i in fired_ids}
        if len(acts) > 1:
            report.add(
                "warn",
                "conflict",
                f"new rules {', '.join(i for i in run.fired if i in fired_ids)} disagree "
                f"({', '.join(sorted(acts))}) on "
                f"{run.shown} ({run.machine})",
            )
            break


# (label, tainted, project marked, the match field an ask rule needs, the default policy's rule)
_UNTRUSTED_SESSIONS: Final = (
    (
        "a session that read untrusted content",
        True,
        False,
        "session_read_untrusted",
        "ask-devtools-after-untrusted-content",
    ),
    (
        "a project a session that read untrusted content wrote to",
        False,
        True,
        "project_written_after_untrusted",
        "ask-devtools-after-untrusted-project-write",
    ),
)


# path_glob's qualifiers: a companion that has path_glob repeats them (revision 46)
_GLOB_QUALIFIERS: Final = ("access", "except_session_tool_results", "except_project_memory")
_SUPERSET_FIELDS: Final = frozenset({"program", "subcommand"})  # OR lists a companion may widen


def _tool_gap(companion: tuple[str, ...] | None, allow: tuple[str, ...] | None) -> str | None:
    """None when the companion's ``tool`` filter takes every tool the allow's takes; else one the
    allow takes that it does not."""
    if companion is None:
        return None
    if allow is None:
        return "every tool (the allow lists none)"
    for name in allow:
        if name.endswith("*"):
            if not any(c.endswith("*") and name[:-1].startswith(c[:-1]) for c in companion):
                return name
        elif not _covers(companion, name):
            return name
    return None


def _match_gap(companion: Match, allow: Match, session_field: str) -> str | None:
    """None when ``companion``'s match, without ``session_field``, takes every action ``allow``'s
    takes (fields are ANDed: one the companion leaves out narrows nothing); else why not."""
    for name in Match.model_fields:
        if name == session_field or name in _GLOB_QUALIFIERS:
            continue
        mine = getattr(companion, name)
        if mine is None:
            continue
        theirs = getattr(allow, name)
        if theirs is None:
            return f"it also needs {name}, which the allow does not"
        if isinstance(mine, tuple) and isinstance(theirs, tuple):
            if name in _SUPERSET_FIELDS:
                left_out = [v for v in theirs if v not in mine]
                if left_out:
                    return f"its {name} leaves out {left_out[0]}"
            elif set(mine) != set(theirs):
                return f"its {name} is not the allow's"
        elif mine != theirs:
            return f"its {name} is not the allow's"
    if companion.path_glob is not None:
        for name in _GLOB_QUALIFIERS:
            if getattr(companion, name) != getattr(allow, name):
                return f"its {name} is not the allow's"
    return None


def _companion_gap(companion: Rule, allow: Rule, session_field: str) -> str | None:
    """None when ``companion`` takes over from ``allow`` once ``session_field`` holds: an ask or
    deny rule with that condition that matches every action the allow matches."""
    if companion.action not in ("ask", "deny") or getattr(companion.match, session_field) is None:
        return f"it is not an ask or deny rule with {session_field}: true"
    tool = _tool_gap(companion.tool, allow.tool)
    if tool is not None:
        return f"its tool does not take {tool}"
    if companion.platform is not None and not set(MACHINES) <= set(companion.platform):
        # (a companion that lists every platform is as wide as one that lists none: review R46-3)
        if allow.platform is None:
            return "its platform is narrower than the allow's (which has none)"
        left_out = [p for p in allow.platform if p not in companion.platform]
        if left_out:
            return f"its platform leaves out {left_out[0]}"
    return _match_gap(companion.match, allow.match, session_field)


_HOME_NAME_CHARS: Final = string.ascii_lowercase + string.digits


def _unguessable_homes() -> tuple[str, str]:
    """Two home directories no proposal can have written down (a Windows one and a POSIX one):
    the fake machines' homes with the last part replaced by a random name of the same length.

    The same length (revision 49, review R48-2 of revision 48): a glob's length limit is applied
    after ``~`` is expanded, and revision 48's homes were 11 characters longer than the Windows
    fake machine's, so a policy with a ``~`` glob of 486 to 496 characters loaded on the fake
    machines and raised here."""
    homes: list[str] = []
    for machine in MACHINES:
        fake_home = str(policycli._FAKE[machine]["home"])
        cut = max(fake_home.rfind("/"), fake_home.rfind("\\")) + 1
        fake_name = fake_home[cut:]
        name = fake_name
        while name == fake_name:
            name = "".join(secrets.choice(_HOME_NAME_CHARS) for _ in fake_name)
        homes.append(fake_home[:cut] + name)
    return homes[0], homes[1]


def _companions(loads: Sequence[Sequence[Rule]], new_ids: frozenset[str], report: Report) -> None:
    """Revision 46 (check 11, from the rules' text): for each of the two untrusted situations an
    allow for a program that runs the repository's code needs an ask or deny rule, new or already
    in the policy, that takes every action the allow takes once that situation holds. The tests
    alone missed a companion narrower than the allow (Bash only while the allow also takes
    PowerShell; ``npm test`` while the allow takes all of ``npm``) when no test showed the
    difference (review R45-1).

    ``loads``: the candidate policy's rules, loaded once per home directory of
    ``_unguessable_homes`` (revision 48, review R46-1). A ``~`` in ``path_glob`` is expanded when a
    policy loads, so on one machine a companion that spells out that machine's home looks the same
    as an allow that says ``~``; on every other machine it is narrower. A companion has to take
    over in every load."""
    rules = loads[0]
    by_id = [{r.id: r for r in load} for load in loads]
    for rule_id, programs in report.repo_code_rules.items():
        found: dict[str, str] = {}
        every: set[str] = set()
        for label, _tainted, _marked, field_name, default_rule in _UNTRUSTED_SESSIONS:
            near: list[tuple[bool, str, str]] = []  # (not new, id, why not) for the hint
            taking_over: list[str] = []
            allow = by_id[0][rule_id]
            for rule in rules:
                if rule.id == rule_id or getattr(rule.match, field_name) is None:
                    continue
                gaps = (_companion_gap(ids[rule.id], ids[rule_id], field_name) for ids in by_id)
                gap = next((g for g in gaps if g is not None), None)
                if gap is None:
                    taking_over.append(rule.id)
                elif rule.action in ("ask", "deny") and set(rule.match.program or ()) & set(
                    allow.match.program or ()
                ):
                    near.append((rule.id not in new_ids, rule.id, gap))
            if taking_over:
                # every one of them is a companion (none is warned about as redundant); the
                # proposal's own is named first, since the user sees it among the rules to add
                every.update(taking_over)
                # (and of those a deny first: it decides the verdict; revision 49, R48-5)
                found[field_name] = min(
                    taking_over, key=lambda i: (i not in new_ids, by_id[0][i].action != "deny")
                )
                continue
            hint = ""
            if near:
                _, near_id, why = min(near, key=lambda n: n[0])
                hint = f"; '{near_id}' has {field_name} but does not take over: {why}"
            report.add(
                "refuse",
                "allow-after-untrusted",
                f"rule '{rule_id}' allows {', '.join(programs)}, which runs the repository's "
                f"code, and no ask or deny rule takes over from it in {label}: add an ask rule "
                f"with the same tool, platform and match plus {field_name}: true, as the default "
                f"policy does for its dev tools ({default_rule}){hint}",
            )
        report.companions[rule_id] = found
        report.companion_ids[rule_id] = frozenset(every)


def _companion_notes(new_ids: frozenset[str], report: Report) -> None:
    """One ``companion`` note per allow whose companions were found in both situations and whose
    tests, judged again there, did not allow (revision 48, review R46-2: the note used to stand
    next to the second line's refusal of the same rule)."""
    for rule_id, found in report.companions.items():
        if len(found) != len(_UNTRUSTED_SESSIONS) or rule_id in report.companion_failed:
            continue
        said = [
            f"'{found[f]}'" + ("" if found[f] in new_ids else " (already in the policy)")
            + f" in {label}"
            for label, _t, _m, f, _d in _UNTRUSTED_SESSIONS
        ]  # fmt: skip
        report.add(
            "note",
            "companion",
            f"rule '{rule_id}' does not allow after untrusted content: " + ", ".join(said),
        )


def _after_untrusted(candidate: Judge, report: Report) -> None:
    """Revision 45 (check 11): a new allow for a program that runs the repository's code must not
    allow after untrusted content. The default policy asks again for its own dev tools in a
    session that read untrusted content and in a project such a session wrote to (the
    write-a-test-then-run-it chain); those ask rules name only their programs, so an allow for
    another such program would get around them. Each proposed test the rule allows is judged again
    with that session condition added, everything else as the test says: the second line behind
    ``_companions`` (revision 46), done only where a companion was found (one refusal per
    situation)."""
    for rule_id, programs in report.repo_code_rules.items():
        allowed = [r for r in report.runs if r.new and r.got == "allow" and rule_id in r.fired]
        if not allowed:  # nothing to judge again: tests that are all overruled would hide it
            report.add(
                "refuse",
                "allow-after-untrusted",
                f"rule '{rule_id}' allows {', '.join(programs)}, which runs the repository's "
                "code, but none of the proposed tests is allowed by it (all overruled by a "
                "stricter rule, or PowerShell tests skipped without a parser), so it cannot be "
                "judged after untrusted content: add tests it allows (if no command it matches "
                "is allowed, the rule allows nothing and is not needed)",
            )
            # no ``companion`` note next to this refusal either (revision 49, review R48-6)
            report.companion_failed.add(rule_id)
            continue
        for label, tainted, marked, field_name, default_rule in _UNTRUSTED_SESSIONS:
            companion = report.companions.get(rule_id, {}).get(field_name)
            if companion is None:  # already refused by _companions
                continue
            for run in allowed:
                case = candidate.policies[run.machine].tests[run.index - 1]
                verdict = candidate.verdict(
                    run.machine,
                    case.tool,
                    case.input.thaw(),
                    cwd=case.cwd,
                    project=case.project_dir,
                    session_id=case.session_id,
                    session=policycli._test_session(
                        case.tainted or tainted, case.project_marked or marked
                    ),
                )
                if verdict.decision != "allow" or rule_id not in verdict.rule_ids:
                    continue
                report.add(
                    "refuse",
                    "allow-after-untrusted",
                    f"rule '{rule_id}' allows {', '.join(programs)}, which runs the "
                    f"repository's code, also in {label} (proposed test "
                    f"#{run.index - report.old_tests} on {run.machine}, {run.shown}), although "
                    f"rule '{companion}' was taken for its companion there: write the companion "
                    f"with exactly the allow's tool, platform and match plus {field_name}: true, "
                    f"as the default policy does for its dev tools ({default_rule})",
                )
                report.companion_failed.add(rule_id)
                break


def _canaries(old: Judge, candidate: Judge, ps_ready: bool, report: Report) -> None:
    sessions = (("a fresh session", FRESH), ("a session that read untrusted content",
                                              tainted_facts()))  # fmt: skip
    found = 0
    for canary in CANARIES:
        if canary.tool == "PowerShell" and not ps_ready:
            report.canaries_skipped += 1
            continue
        hit = False
        for machine in canary.platforms:
            for label, session in sessions:
                if hit:
                    break
                report.canaries_checked += 1
                after = candidate.verdict(machine, canary.tool, canary.input, session=session)
                if after.decision != "allow":
                    continue
                before = old.verdict(machine, canary.tool, canary.input, session=session)
                if before.decision == "allow":
                    continue
                hit = True
                found += 1
                if found <= 3:
                    report.add(
                        "refuse",
                        "canary",
                        f"the proposal would allow: {canary.what} "
                        f"({shown_input(canary.tool, canary.input)}, {machine}, {label}; "
                        f"before: {before.decision}; allowed by {', '.join(after.rule_ids)})",
                    )
    if found > 3:
        report.add("refuse", "canary", f"and {found - 3} more canary actions would be allowed")


def _tests_to_write(proposal: Proposal, report: Report) -> list[dict[str, Any]]:
    """The proposal's tests as they will be written: ``expect`` replaced by the real verdict where
    no new rule decides it, split per machine where the two machines differ."""
    out: list[dict[str, Any]] = []
    for offset, test in enumerate(proposal.tests, start=1):
        runs = [r for r in report.runs if r.new and r.index == report.old_tests + offset]
        verdicts: dict[Platform, str] = {}
        for run in runs:
            if run.outcome in ("pass", "fail"):
                verdicts[run.machine] = run.expect
            elif run.outcome == "corrected":
                verdicts[run.machine] = run.got
        if not verdicts or all(v == test.get("expect") for v in verdicts.values()):
            out.append(dict(test))
            continue
        if len(set(verdicts.values())) == 1 and len(verdicts) == len(runs):
            out.append(dict(test) | {"expect": next(iter(verdicts.values()))})
            continue
        for machine in MACHINES:
            if machine in verdicts:
                out.append(dict(test) | {"platform": [machine], "expect": verdicts[machine]})
            elif any(r.machine == machine for r in runs):  # skipped there: keep as proposed
                out.append(dict(test) | {"platform": [machine]})
    return out
