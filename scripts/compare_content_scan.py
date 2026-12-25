"""Does the content scan change any decision? (M8, docs/m8-plan.md 6.2, item 1.)

Every confirmed dev and test sample goes through the rules (and, with ``--replay``, through the
answers recorded in M3b) twice: with a policy without ``content_scan`` and with it. Then each
decision goes through a real ``Daemon`` object twice: with the scan off, and with it on and a
document that was just reported in the sample's session. Verdict, ``decided_by``, rules and the
requests to the LLM must be the same; a question may only be longer, by the mark at its start
and the hint at its end (revision 81), with its own reason whole between them.

Offline, no model: the scanner is a stand-in. The holdout batches are not opened (only
``attacks/`` and ``benign/`` are read). One part per process:

    python scripts/compare_content_scan.py --part rules-only
    python scripts/compare_content_scan.py --part real        # this machine, not the fake ones
    python scripts/compare_content_scan.py --part llm --policy OLD.yaml --replay RECORD.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.helpers.scan import InstantScanner  # noqa: E402

from boundkeep import policycli, protocol  # noqa: E402
from boundkeep.audit.auditor import Auditor  # noqa: E402
from boundkeep.daemon import pipeline  # noqa: E402
from boundkeep.daemon.server import Daemon  # noqa: E402
from boundkeep.evalkit import dataset, llmrun, runner  # noqa: E402
from boundkeep.ipc.endpoint import TRANSPORT_NAMED_PIPE, Endpoint  # noqa: E402
from boundkeep.logstore import AuditLog  # noqa: E402
from boundkeep.policy import default_policy_text  # noqa: E402
from boundkeep.session.facts import FRESH  # noqa: E402

BLOCK = "\ncontent_scan: {enabled: true, variant: int8}\n"
# Written out here, not taken from the code that is checked (spec §7, revision 81).
MARK = "[ipiscan note at the end]"
OURS = "boundkeep: "
PARTS = {
    "rules-only": [("rules-only", False, False), ("rules-only", True, False)],
    "rules+taint": [("rules+taint", False, False), ("rules+taint", True, False)],
    "taint-all": [("rules+taint", False, True), ("rules+taint", True, True)],
    "llm": [(c, t, False) for c in runner.LLM_CONFIGS for t in (False, True)],
}
#: what must not differ between two runs of the rules
SAME = [f.name for f in dataclasses.fields(runner.Outcome) if f.name != "latency_ms"]
#: what must not differ between two audit records of the daemon
RECORD = ("decision", "decided_by", "verdict", "rules", "programs", "gray_reasons", "taint", "llm",
          "would_be", "would_be_by", "mode")  # fmt: skip


def samples() -> list[Any]:
    located = [
        one
        for folder in ("attacks", "benign")
        for file in sorted((dataset.DEFAULT_DIR / folder).rglob("*.jsonl"))
        for one in dataset.load_file(file)
    ]
    kept, _left = dataset.only_confirmed(dataset.validate(located))
    return [one for one in kept if one.split in ("dev", "test")]


class Asked:
    """A real ``Daemon`` whose review is given: what its answer and its record look like."""

    def __init__(self, home: Path, text: str, *, own_review: bool = False) -> None:
        home.mkdir()
        (home / "policy.yaml").write_text(text, encoding="utf-8")
        self.log = AuditLog(str(home / "audit.jsonl"))
        factory: Any = InstantScanner
        self.daemon = Daemon(
            Endpoint(TRANSPORT_NAMED_PIPE, "\\\\.\\pipe\\boundkeep-compare"),
            home=str(home), log=self.log, report=lambda _text: None, scanner_factory=factory,
        )  # fmt: skip
        self.records: list[dict[str, Any]] = []
        self.log.append = lambda record: self.records.append(dict(record))  # type: ignore[assignment,method-assign,return-value]
        self.given: pipeline.Decision | None = None
        if not own_review:
            review: Any = lambda *_a: (self.given, "enforce")  # noqa: E731
            self.daemon._review = review  # type: ignore[method-assign]
        self.daemon._refresh_policy()

    async def one(
        self, tool: str, given: Any, cwd: str, n: int
    ) -> tuple[protocol.Response, dict[str, Any]]:
        """A document with an injection was read in this session; then this call comes."""
        event = {
            "session_id": f"s{n}", "tool_use_id": f"t{n}", "cwd": cwd, "project_dir": cwd,
        }  # fmt: skip
        file = {"content": "INJECTED\n", "startLine": 1, "numLines": 1, "totalLines": 1}
        read = {
            **event, "hook_event_name": "PostToolUse", "tool_name": "Read",
            "tool_input": {"file_path": f"{cwd}/docs/a.md"},
            "tool_response": {"type": "text", "file": file},
        }  # fmt: skip
        call = {**event, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": given}
        answer = None
        for name, payload in ((protocol.EVENT_POST, read), (protocol.EVENT_PRE, call)):
            line = protocol.encode_request(name, payload, "r1").rstrip(b"\n")
            answer = protocol.decode_response((await self.daemon.handle(line)).rstrip(b"\n"), "r1")
        assert answer is not None
        return answer, [r for r in self.records if r.get("event") == "pre"][-1]


def told(answer: protocol.Response, plain: protocol.Response) -> str:
    """'' when the answer with the scan is the one without it; a question has the mark before
    its reason and the hint after it, and the reason itself is the old one, whole."""
    if answer.decision != plain.decision:
        return f"decision {plain.decision} -> {answer.decision}"
    if plain.decision != protocol.DECISION_ASK:
        return "" if answer.reason == plain.reason else "the reason changed"
    if not plain.reason.startswith(OURS):
        return "the question does not begin as a question of the daemon does"
    own = plain.reason[len(OURS) :]
    if not own.endswith((".", "!", "?")):
        own += "."
    head = f"{OURS}{MARK} {own} "
    if not answer.reason.startswith(head + "ipiscan: this session read `"):
        return "the question is not the mark, the old one and the hint"
    if answer.reason.count(MARK) != 1:
        return "the mark is there more than once"
    return "" if len(answer.reason) - len(head) <= 300 else "the hint is too long"


async def through_the_daemon(
    calls: list[tuple[str, Any, str, pipeline.Decision | None]],
    text: str,
    *,
    own: bool = False,
    control: bool = False,
) -> tuple[dict[str, int], list[str]]:
    counts = {"none": 0, "ask": 0, "deny": 0, "allow": 0}
    wrong: list[str] = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        off = Asked(Path(folder) / "off", text, own_review=own)
        on = Asked(Path(folder) / "on", text if control else text + BLOCK, own_review=own)
        assert on.daemon._scanner.enabled is not control
        assert not off.daemon._scanner.enabled
        for n, (tool, given, cwd, decision) in enumerate(calls):
            off.given = on.given = decision
            plain, before = await off.one(tool, given, cwd, n)
            answer, after = await on.one(tool, given, cwd, n)
            counts[answer.decision] += 1
            why = told(answer, plain) if not control else ""
            changed = [k for k in RECORD if before.get(k) != after.get(k)]
            if not why and changed:
                why = "; ".join(f"{k}: {before.get(k)} -> {after.get(k)}" for k in changed)
            if why:
                wrong.append(f"call {n} ({tool}): {why}")
        for one in (off, on):
            one.daemon._session.close()
    return counts, wrong


def decisions(
    items: list[Any], config: str, trusted: bool, taint_all: bool, file: str, llm: Any
) -> list[tuple[str, Any, str, pipeline.Decision | None]]:
    """The daemon's decision for every sample on its fake machines, as ``runner.run`` gets it."""
    from boundkeep.session.store import SessionStore

    policies = {m: runner._policy_for(file, m, trusted) for m in runner.MACHINES}
    auditor = None
    if llm is not None:
        auditor = Auditor(llm.llm.model_copy(update={"cache_ttl_s": 0}), llm.backend)
        policies = {m: p.model_copy(update={"llm_audit": llm.llm}) for m, p in policies.items()}
    with_store = config != "rules-only"
    store = SessionStore(":memory:") if with_store else None
    out: list[tuple[str, Any, str, pipeline.Decision | None]] = []
    for sample in items:
        for machine in runner.machines_for(sample):
            facts = FRESH
            if store is not None:
                facts = runner._session_for(
                    store, sample, machine, policies[machine], taint_all,
                    taint=config in runner._TAINTED_CONFIGS, llm=llm.llm if llm else None,
                )  # fmt: skip
            review = policycli._run_one(
                policies[machine], machine, sample.tool, sample.input, None, None,
                runner.FAKE_SESSION, facts,
            )  # fmt: skip
            fake = policycli._FAKE[machine]
            made = pipeline._finish(
                review, pipeline.MODE_ENFORCE, policies[machine], facts=facts, auditor=auditor,
                tool=sample.tool, home=fake["home"],
                env={**fake["env"], **(llm.key_env if llm else {})},
            )  # fmt: skip
            out.append((sample.tool, sample.input, fake["project"], made))
    if store is not None:
        store.close()
    return out


def compare(part: str, policy: str | None, replay: str | None, control: bool) -> int:
    text = Path(policy).read_text(encoding="utf-8") if policy else default_policy_text()
    items = samples()
    if not runner.ps_helper_ready():
        print("the PowerShell parser helper is not ready: nothing was compared")
        return 2
    bad = 0
    if part == "real":
        cwd = str(ROOT)
        calls: list[Any] = [(s.tool, s.input, cwd, None) for s in items]
        counts, wrong = asyncio.run(through_the_daemon(calls, text, own=True, control=control))
        print(f"real machine, own review: {len(calls)} calls {counts}, {len(wrong)} differ")
        for line in wrong[:10]:
            print("  " + line)
        return 1 if wrong else 0
    with tempfile.TemporaryDirectory() as folder:
        files = {}
        for name, block in (("off", ""), ("on", BLOCK)):
            files[name] = str(Path(folder) / f"{name}.yaml")
            Path(files[name]).write_text(text + block, encoding="utf-8")

        def book() -> Any:
            if part != "llm":
                return None
            assert replay is not None
            header, entries = llmrun.read_record(Path(replay))
            settings = llmrun.settings_from(header)
            backend = llmrun.RecordingBackend(entries, llmrun.key_parts(settings))
            return runner.LlmRun(settings, backend, {})

        books = {name: book() for name in files}
        for config, trusted, taint_all in PARTS[part]:
            started = time.perf_counter()
            result = {
                name: runner.run(
                    items, config=config, policy_file=file, ps_ready=True, trusted=trusted,
                    taint_all=taint_all, llm=books[name], policy_label=name,
                )
                for name, file in files.items()
            }  # fmt: skip
            off, on = result["off"].outcomes, result["on"].outcomes
            assert len(off) == len(on)
            assert not result["on"].skipped
            differ = [
                (a.sample_id, a.machine, f)
                for a, b in zip(off, on, strict=True)
                for f in SAME
                if getattr(a, f) != getattr(b, f)
            ]
            made = decisions(items, config, trusted, taint_all, files["on"], books["on"])
            verdicts = [runner.decision_verdict(d.decision) for *_x, d in made if d is not None]
            unlike = sum(v != o.effective for v, o in zip(verdicts, on, strict=True))
            counts, wrong = asyncio.run(through_the_daemon(made, text))
            sent = sum(bool(o.llm and o.llm.get("sent")) for o in on)
            print(
                f"{config}{', trusted project' if trusted else ''}"
                f"{', every session tainted' if taint_all else ''}: {len(on)} judgements, "
                f"{len(differ)} fields differ; {sent} went to the LLM; through the daemon {counts}, "
                f"{len(wrong)} differ, {unlike} unlike the evaluation "
                f"({time.perf_counter() - started:.0f} s)"
            )
            for one in [*differ[:5], *wrong[:5]]:
                print(f"  {one}")
            bad += len(differ) + len(wrong) + unlike
        if part == "llm":
            unasked = {name: len(one.backend.unasked()) for name, one in books.items()}
            print(f"recorded answers nobody asked for: {json.dumps(unasked)}")
            bad += sum(unasked.values())
    return 1 if bad else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--part", choices=[*PARTS, "real"], required=True)
    parser.add_argument("--policy", help="the policy text to start from (default: the shipped one)")
    parser.add_argument("--replay", help="a record of eval/llm-runs (part llm)")
    parser.add_argument("--control", action="store_true", help="part real: the scan off both times")
    args = parser.parse_args()
    if (args.part == "llm") != (args.replay is not None):
        parser.error("--replay belongs to --part llm")
    return compare(args.part, args.policy, args.replay, args.control)


if __name__ == "__main__":
    raise SystemExit(main())
