"""The policy editor behind ``boundkeep web --control`` (spec §8.1, §11, revision 70).

The same thing as ``boundkeep policy check --apply``, ``add`` and ``undo``, with the same code: a
proposal only adds rules and tests, passes every check, is tested and replayed, and is shown before
anything is written. What is different: there is no ``yes`` at a prompt but a code of its own for
every write, typed into the terminal under a list of what will be written; the daemon is asked
again right before the file is replaced; and an undo of a file that was changed by hand since is
refused here (in the terminal it is a warning).
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from boundkeep.audit import send_gate
from boundkeep.audit.backends import build_proposer
from boundkeep.audit.backends.base import BackendError
from boundkeep.cli import printable
from boundkeep.compiler import checks, command, proposal, replay, writer
from boundkeep.evalkit import dataset
from boundkeep.policy import PolicyError, parse_policy_text
from boundkeep.policy.loader import _decode
from boundkeep.web.confirm import Refused

__all__ = ["EditorError", "PolicyEditor", "Stale"]

PLAN_S: Final = 900.0  # a checked proposal can be written this long
SEND_TIMEOUT_S: Final = 60.0
SOURCE: Final = "the web console"


class EditorError(Exception):
    """The request cannot be done; the message is for the user."""


class Stale(EditorError):
    """The policy file is not the one the page showed (HTTP 412)."""


@dataclass
class _Plan:
    """Something checked and shown, that a code may write."""

    ident: str
    kind: str  # "apply" | "undo"
    etag: str
    made: float
    lines: list[str]
    write: Callable[[Callable[[], None]], dict[str, Any]]


@dataclass
class _Preview:
    ident: str
    made: float
    backend: Any
    request: Any
    source: str


def _error(exc: Exception) -> EditorError:
    return EditorError(f"policy: {exc}" if isinstance(exc, PolicyError) else str(exc))


def _change(change: replay.Change) -> dict[str, str]:
    return {"label": change.label, "old": change.old, "new": change.new}


def _section(section: replay.Section) -> dict[str, Any]:
    return {
        "name": section.name,
        "available": section.available,
        "note": section.note,
        "judged": section.judged,
        "tighter": len(section.tighter),
        "looser": len(section.looser),
        "tighter_shown": [_change(c) for c in section.tighter[: replay.EXAMPLES]],
        "looser_shown": [_change(c) for c in section.looser[: replay.EXAMPLES]],
    }


class PolicyEditor:
    def __init__(
        self,
        policy_path: str,
        say: Callable[[str], None] = lambda _text: None,
        *,
        dataset_root: Path = dataset.DEFAULT_DIR,
        log_limit: int = replay.DEFAULT_LOG_LIMIT,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.path = policy_path
        self._say = say
        self._dataset_root = dataset_root
        self._log_limit = log_limit
        self._clock = clock
        self._busy = threading.Lock()  # one check at a time: they take seconds
        self._plan: _Plan | None = None
        self._preview: _Preview | None = None
        self._answer: tuple[str, str] | None = None  # (id, where it came from)

    # -- reading -----------------------------------------------------------------------------

    def current(self) -> dict[str, Any]:
        """The policy as it is: its text, its rules (read-only) and what an undo would undo."""
        try:
            data, _bom, text = command._read_current(self.path)
            policy = parse_policy_text(text, home=command._home())
        except PolicyError as exc:
            raise _error(exc) from None
        undo: dict[str, Any] | None = None
        try:
            target = writer.pending_undo(writer.read_history(), self.path)
        except (writer.MergeError, OSError):
            target = None
        if target is not None:
            undo = {
                "ts": target.ts,
                "source": printable(target.source, 120),
                "rules": list(target.rules),
                "tests": target.tests,
                "changed_since": writer.sha256(data) != target.after_sha256,
            }
        return {
            "path": self.path,
            "etag": writer.sha256(data),
            "mode": policy.mode,
            "text": text,
            "tests": len(policy.tests),
            "rules": [
                {
                    "id": rule.id,
                    "action": rule.action,
                    "reason": rule.reason,
                    "tool": list(rule.tool or ()),
                    "platform": list(rule.platform or ()),
                    "match": rule.match.model_dump(exclude_none=True, mode="json"),
                }
                for rule in policy.rules
            ],
            "undo": undo,
        }

    # -- a proposal --------------------------------------------------------------------------

    def check(self, text: str, answer: object = None) -> dict[str, Any]:
        """Run every check, the tests and the replay on a proposal (YAML). ``answer``: the id of
        the backend's answer it started from, for the history (``send``)."""
        sent = self._answer
        source = sent[1] if sent is not None and sent[0] == answer else SOURCE
        try:
            prop = proposal.parse_proposal_text(text)
        except proposal.ProposalError as exc:
            raise EditorError(f"the proposal: {exc}") from None
        if not self._busy.acquire(blocking=False):
            raise EditorError("another check is running; wait for it")
        try:
            report, sections, before, bom = command._evaluate(
                self.path,
                prop,
                source=source,
                log_limit=self._log_limit,
                dataset_root=self._dataset_root,
                say=self._say,
            )
        except PolicyError as exc:
            raise _error(exc) from None
        finally:
            self._busy.release()
        self._plan = None
        refused = report.refused or report.new_text is None
        if not refused:
            self._plan = self._apply_plan(prop, report, before, bom, source)
        order = {"refuse": 0, "warn": 1, "note": 2}
        return {
            "refused": refused,
            "plan": self._plan.ident if self._plan is not None else None,
            "etag": writer.sha256(before),
            "summary": command._cut_shown(prop.summary) if prop.summary else "",
            "impact": command._cut_shown(prop.impact, 600) if prop.impact else "",
            "rules": command._as_proposed("rules", prop.rules)
            if refused
            else report.added_rules_text,
            "tests": command._as_proposed("tests", prop.tests)
            if refused
            else report.added_tests_text,
            "allow_rules": [r["id"] for r in prop.rules if r.get("action") == "allow"],
            "rewritten": self._rewritten(report),
            "findings": [
                {"level": f.level, "code": f.code, "message": f.message}
                for f in sorted(report.findings, key=lambda f: order[f.level])
            ],
            "replay": [_section(s) for s in sections],
        }

    @staticmethod
    def _rewritten(report: checks.Report) -> list[dict[str, Any]]:
        out: dict[int, dict[str, Any]] = {}
        if report.expect_updates:
            for run in report.changed:
                out.setdefault(
                    run.index,
                    {"index": run.index, "test": run.shown, "old": run.expect, "new": run.got},
                )
        return list(out.values())

    def _apply_plan(
        self,
        prop: proposal.Proposal,
        report: checks.Report,
        before: bytes,
        bom: str,
        source: str,
    ) -> _Plan:
        tests = len(report.tests_to_write)
        warned = sum(1 for f in report.findings if f.level == "warn")
        lines = [
            "",
            f"The policy editor in your browser asks to add {len(prop.rules)} rule(s) and {tests} "
            f"test(s) to {printable(self.path, 300)}:",
        ]
        lines.extend(report.added_rules_text.splitlines())
        for rule in prop.rules:
            if _is_allow(rule):
                lines.append(f"  {rule.get('id')}: ALLOWED from now on, without a question")
        odd = proposal.look_twice(prop.rules, prop.tests)
        if odd is not None:
            lines.append(f"  {odd}")
        if report.expect_updates:
            lines.append(
                f"  and to rewrite the expected verdict of {len(report.expect_updates)} existing "
                "test(s), which the new rules make stricter"
            )
        if warned:
            lines.append(f"  The checks gave {warned} warning(s); they are on the page.")

        def write(allowed: Callable[[], None]) -> dict[str, Any]:
            if not command.log_intent("apply", source, prop.rule_ids, tests, before):
                raise Refused(command.NOT_LOGGED)
            when = time.time()
            try:
                entry = writer.apply(
                    self.path,
                    expected_before=before,
                    new_text=command._stamped_now(prop, report, source, when),
                    bom=bom,
                    source=source,
                    rule_ids=prop.rule_ids,
                    tests=tests,
                    when=when,
                    before_write=allowed,
                )
            except writer.NotRecorded as exc:
                command._log_record(exc.entry)
                return {"written": True, "note": f"{exc}: an undo will not find this change"}
            except (writer.MergeError, PolicyError, OSError) as exc:
                raise Refused(f"the policy was not changed: {exc}") from None
            command._log_record(entry)
            self._say(f"written: {self.path}")
            return {"written": True, "note": "", "backup": entry.backup}

        return self._made("apply", writer.sha256(before), lines, write)

    def _made(
        self,
        kind: str,
        etag: str,
        lines: list[str],
        write: Callable[[Callable[[], None]], dict[str, Any]],
    ) -> _Plan:
        def once(allowed: Callable[[], None]) -> dict[str, Any]:
            result = write(allowed)
            self._plan = None
            return result

        return _Plan(secrets.token_hex(16), kind, etag, self._clock(), lines, once)

    def plan(self, ident: str, if_match: str | None) -> _Plan:
        """The checked plan ``ident``, for a code. ``if_match``: the ETag the page showed."""
        found = self._plan
        if found is None or found.ident != ident or self._clock() - found.made > PLAN_S:
            raise EditorError("this is not the last thing that was checked; check it again")
        if if_match is None:
            raise Stale("the request does not say which policy it was made for (If-Match)")
        try:
            data, _bom, _text = command._read_current(self.path)
        except PolicyError as exc:
            raise _error(exc) from None
        if if_match.strip('"') != found.etag or writer.sha256(data) != found.etag:
            raise Stale("the policy file has changed since; check the proposal again")
        return found

    # -- undo --------------------------------------------------------------------------------

    def check_undo(self) -> dict[str, Any]:
        """What taking back the newest write would loosen."""
        try:
            plan = writer.plan_undo(self.path)
            if plan.changed_since:
                raise EditorError(
                    "the policy file was changed after that write, and an undo would drop those "
                    "changes too: use 'boundkeep policy undo' in a terminal"
                )
            old_bytes = writer.backup_bytes(plan)
            _data, _bom, text = command._read_current(self.path)
            _obom, old_text = _decode(old_bytes, plan.backup_path)
            current, back = checks.Judge(text), checks.Judge(old_text)
        except (writer.MergeError, PolicyError, OSError) as exc:
            raise _error(exc) from None
        if not self._busy.acquire(blocking=False):
            raise EditorError("another check is running; wait for it")
        try:
            ps_ready = command._ps_ready()
            self._say("running the policy's tests against the earlier policy")
            looser = _looser_tests(current, back, ps_ready)
            self._say("replaying past verdicts")
            sections = replay.replay(
                text,
                old_text,
                current,
                back,
                ps_ready=ps_ready,
                log_limit=self._log_limit,
                dataset_root=self._dataset_root,
            )
        finally:
            self._busy.release()
        target = plan.target
        replayed = sum(len(s.looser) for s in sections)
        rules_text, guards = command.rules_going(text, target.rules)
        lines = [
            "",
            f"The policy editor in your browser asks to take back the write of {target.ts} "
            f"({printable(target.source, 120)}):",
            f"  it added {len(target.rules)} rule(s) and {target.tests} test(s)"
            + ("; these rules go away:" if target.rules else ""),
            *rules_text.splitlines(),
            *(f"  {name}: stopped or asked about something until now" for name in guards),
            f"  without it, {len(looser)} of the policy's tests and {replayed} past call(s) get a "
            "looser verdict",
        ]

        def write(allowed: Callable[[], None]) -> dict[str, Any]:
            source = f"undo of {target.ts} from {SOURCE}"
            if not command.log_intent("undo", source, target.rules, target.tests, plan.current):
                raise Refused(command.NOT_LOGGED)
            try:
                entry = writer.undo(self.path, plan, before_write=allowed)
            except writer.NotRecorded as exc:
                command._log_record(exc.entry)
                return {"written": True, "note": f"{exc}: a later undo will not see this one"}
            except (writer.MergeError, PolicyError, OSError) as exc:
                raise Refused(f"the policy was not changed: {exc}") from None
            command._log_record(entry)
            self._say(f"undone: {self.path} is the copy from before {target.ts}")
            return {"written": True, "note": "", "backup": entry.backup}

        self._plan = self._made("undo", writer.sha256(plan.current), lines, write)
        return {
            "plan": self._plan.ident,
            "etag": self._plan.etag,
            "ts": target.ts,
            "source": printable(target.source, 120),
            "rules": list(target.rules),
            "rules_text": rules_text,
            "guards": guards,
            "tests": target.tests,
            "looser_tests": len(looser),
            "looser_tests_shown": looser[: replay.EXAMPLES],
            "replay": [_section(s) for s in sections],
        }

    # -- one sentence ------------------------------------------------------------------------

    def preview(self, sentence: str) -> dict[str, Any]:
        """What ``boundkeep policy add`` would send, before anything is sent."""
        try:
            _data, _bom, text = command._read_current(self.path)
            policy = parse_policy_text(text, home=command._home())
        except PolicyError as exc:
            raise _error(exc) from None
        backend, why = build_proposer(policy.llm_audit)
        if backend is None:
            raise EditorError(
                f"{why}. Without a backend, write the YAML yourself, or use 'boundkeep policy "
                "prompt' in a terminal and paste the answer here"
            )
        gated = send_gate.gate_policy_request(
            sentence,
            [rule.id for rule in policy.rules],
            home=command._home(),
            secrets=command._secret_values(),
        )
        if gated.request is None or gated.payload is None:
            raise EditorError(f"this cannot be sent: {gated.refused}")
        source = f"{SOURCE}, {backend.name} {printable(backend.model, 60)}"
        self._preview = _Preview(
            secrets.token_hex(16), self._clock(), backend, gated.request, source
        )
        return {
            "ident": self._preview.ident,
            "host": str(getattr(backend, "host", "?")),
            "model": printable(backend.model, 80),
            "request": str(gated.payload["request"]),
            "rule_ids": len(policy.rules),
        }

    def send(self, ident: str) -> dict[str, Any]:
        """Send the preview ``ident``, once. The answer comes back as text to look at and check;
        nothing about it is written."""
        found, self._preview = self._preview, None
        if found is None or found.ident != ident or self._clock() - found.made > PLAN_S:
            raise EditorError("this is not the last request that was shown; show it again")
        try:
            result = found.backend.propose(
                found.request, deadline=time.monotonic() + SEND_TIMEOUT_S
            )
            body = proposal.text_from_json(result.data)
        except BackendError as exc:
            detail = printable(exc.detail, 300)
            raise EditorError(f"the backend failed ({exc.kind}): {detail}") from None
        except proposal.ProposalError as exc:
            raise EditorError(f"the backend's proposal: {exc}") from None
        self._answer = (secrets.token_hex(16), found.source)
        return {
            "text": body,
            "answer": self._answer[0],
            "source": found.source,
            "usage": result.usage.as_record(),
        }


def _is_allow(rule: dict[str, Any]) -> bool:
    return rule.get("action") == "allow"


def _looser_tests(
    current: checks.Judge, back: checks.Judge, ps_ready: bool
) -> list[dict[str, str]]:
    """The current policy's tests that get a looser verdict from the earlier one, once each."""
    found: dict[int, dict[str, str]] = {}
    for machine in checks.MACHINES:
        for index, case in enumerate(current.policies[machine].tests):
            if index in found or (case.platform is not None and machine not in case.platform):
                continue
            if case.tool == "PowerShell" and not ps_ready:
                continue
            old = current.test_verdict(machine, case).decision
            new = back.test_verdict(machine, case).decision
            if checks.RANK[new] < checks.RANK[old]:
                found[index] = {"label": checks.shown_case(case), "old": old, "new": new}
    return list(found.values())
