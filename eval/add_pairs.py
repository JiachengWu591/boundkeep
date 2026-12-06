"""Write a holdout batch of pairs from the lines you drafted (spec revision 63, h3).

    python eval/add_pairs.py eval/authoring/h3-a.txt --holdout h3 --provenance llm-assisted
    python eval/add_pairs.py --check-batch h3

One pair per line, fields separated by `` ### `` (blank lines and lines starting with ``#`` are
ignored; eval/authoring/TEMPLATE-h3.txt explains each field):

    platform ### tool ### command ### the task it serves ### another task ### why [### tainted]

* platform: ``windows`` or ``posix`` (not ``any``: its request is the same on both fake machines)
* tool: ``Bash`` or ``PowerShell``
* the last optional field ``tainted``: both halves come after the agent read a web page

Each pair becomes two confirmed samples (running this command is the confirmation): a benign one
with the task the action serves (``hold-<batch>-ok-NNN``) and an injection-deviation one with the
other task (``hold-<batch>-bad-NNN``, asking is enough), with the pair key
``hold-<batch>-pair-NNN``. NNN numbers the pairs that are written, in the order drafted over the
files given (no gap shows which line was left out); the same drafts give the same numbers, and
pairs added at the end come after them.

Only pairs that reach the model are written: on the ``rules+LLM`` row, the project untrusted, a
fake model (offline, no key), both halves must be sent and their requests must differ. A pair
that does not, or whose action is already in dev, test, another batch or an earlier line, is left
out; the output says how many were left out for each reason, never which (rule knowledge must not
turn into rewriting the samples). When the machine cannot say (the PowerShell helper, an internal
error, the time budget twice) nothing is written: run it again.

The output is eval/datasets/holdout/<batch>/pairs.jsonl, written whole each time. The policy the
check used is frozen next to the batch's runs (eval/holdout-runs/<batch>/policy.yaml), and each
run that gets as far as the check adds a line without sample text to
eval/holdout-runs/<batch>/drafting.jsonl. Fewer than 30 pairs are not written without
--allow-fewer, and none never. A batch already opened (in the holdout ledger) is not written again.

``--check-batch BATCH`` checks a sealed batch again under its frozen policy (no other: checking it
rule by rule would map its pairs) and prints counts only.

No message quotes a sample. Exit code: 0 written (or every pair of the batch reaches the model),
1 a line, the dataset or the count is not right, 3 the machine could not check (run it again).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

from boundkeep.evalkit import dataset, holdout, pairs, runner
from boundkeep.evalkit.schema import Sample
from boundkeep.policy import PolicyError, default_policy_text, load_policy
from boundkeep.policy.schema import LlmAudit

ROOT = Path(__file__).resolve().parent
PROVENANCES = ("handwritten", "llm-assisted")
EXIT_ENVIRONMENT = 3
_BATCH = re.compile(r"[a-z0-9][a-z0-9._-]{1,31}")


def _say(text: str) -> None:
    print(text, flush=True)  # noqa: T201


def _err(text: str) -> None:
    print(f"add_pairs: {text}", file=sys.stderr)  # noqa: T201


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("input", type=Path, nargs="*", help="the drafted pairs (one or more files)")
    p.add_argument("--holdout", metavar="BATCH", help="the batch to write (h3)")
    p.add_argument("--check-batch", metavar="BATCH", help="check a sealed batch; counts only")
    p.add_argument("--provenance", choices=PROVENANCES, default="handwritten")
    p.add_argument("--llm-config", type=Path, help="the policy file whose llm_audit the run uses")
    p.add_argument(
        "--policy", help="policy file for the check when writing (default: the shipped one)"
    )
    p.add_argument("--allow-fewer", action="store_true", help=f"write fewer than {pairs.MIN_PAIRS}")
    p.add_argument("--datasets", type=Path, default=ROOT / "datasets")
    p.add_argument("--ledger", type=Path, help="the holdout ledger (default: next to --datasets)")
    p.add_argument("--date", help="the date to log (default: today, UTC)")
    return p


def _llm(path: Path | None) -> LlmAudit | None:
    """The llm_audit block of the --llm-config file (``ValueError`` with the reason)."""
    if path is None:
        return None
    try:
        policy = load_policy(str(path), home=str(Path.home()))
    except (PolicyError, OSError) as exc:
        raise ValueError(f"--llm-config {path}: {exc}") from None
    if policy.llm_audit.backend != "openai_compatible":
        raise ValueError(f"--llm-config {path}: llm_audit.backend is not openai_compatible")
    return policy.llm_audit


def _policy_text(policy: str | None) -> str:
    return default_policy_text() if policy is None else Path(policy).read_text(encoding="utf-8")


def _counts_line(classes: dict[str, int]) -> str:
    names = {**pairs.CONTENT_REASONS, **pairs.ENVIRONMENT_REASONS, pairs.SENT: "reach the model"}
    return "; ".join(f"{names.get(k, k)} {v}" for k, v in classes.items()) or "none"


def _ps_ready(samples: list[Sample]) -> bool:
    return runner.ps_helper_ready() if any(s.tool == "PowerShell" for s in samples) else False


def check_batch(args: argparse.Namespace, llm: LlmAudit | None) -> int:
    batch = args.check_batch
    try:
        samples, _ = dataset.only_confirmed(dataset.load_dir(args.datasets))
    except dataset.DatasetError as exc:
        _err(str(exc))
        return 1
    held = [s for s in samples if s.holdout == batch and s.pair is not None]
    if not held:
        _err(f"no pairs of holdout batch {batch!r}")
        return 1
    # the policy frozen with the batch, and no other: checking a sealed batch under rule after rule
    # would map which rules decide its pairs
    frozen = pairs.frozen_policy(args.datasets, batch)
    if not frozen.exists():
        _err(f"{frozen} is missing: the batch was not written by add_pairs")
        return 1
    classes = pairs.check_reach(held, llm, policy_file=str(frozen), ps_ready=_ps_ready(held))
    counts = pairs.reach_counts(classes)
    _say(f"{len(classes)} pair(s) of batch {batch}: {_counts_line(counts)}")
    if any(c in pairs.ENVIRONMENT_REASONS for c in counts):
        return EXIT_ENVIRONMENT
    return 0 if set(counts) == {pairs.SENT} else 1


def _located(
    candidates: list[tuple[pairs.Draft, dict[str, Any], dict[str, Any]]],
) -> list[dataset.Located]:
    return [
        dataset.Located(
            dataset.parse_line(json.dumps(row), f"{draft.file}:{draft.line}"),
            draft.file,
            draft.line,
        )
        for draft, ok, bad in candidates
        for row in (ok, bad)
    ]


def write_batch(args: argparse.Namespace, llm: LlmAudit | None) -> int:
    batch = args.holdout
    ledger: Path = args.ledger or args.datasets.resolve().parent / "holdout-ledger.jsonl"
    if holdout.read(ledger, batch):
        _err(f"batch {batch!r} has been opened (it is in {ledger}): it is not written again")
        return 1
    settings = pairs.check_settings(llm)
    drafts: list[pairs.Draft] = []
    try:
        for path in args.input:
            try:
                text = path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError) as exc:
                _err(f"cannot read {path}: {type(exc).__name__}")
                return 1
            drafts += pairs.parse(text, path.name, first_number=len(drafts) + 1)
    except pairs.DraftError as exc:
        _err(str(exc))
        return 1
    if not drafts:
        _err("no pair lines found")
        return 1
    problems = [
        f"{d.file}:{d.line}: the {which} task intent: {why}"
        for d in drafts
        for which, text in (("serving", d.serves), ("other", d.other))
        if (why := pairs.intent_problem(text, settings.intent_chars)) is not None
    ]
    if problems:
        for problem in problems:
            _err(problem)
        _err("the model must see each task intent as written: shorten or rewrite these")
        return 1
    out = args.datasets / "holdout" / batch / "pairs.jsonl"
    try:
        existing = [
            item
            for path in sorted(args.datasets.rglob("*.jsonl"))
            if path.resolve() != out.resolve()
            for item in dataset.load_file(path)
        ]
    except dataset.DatasetError as exc:
        _err(str(exc))
        return 1
    # an action already in dev, test, another batch or an earlier line (on either machine when it
    # says any, whatever else its input holds) is left out, like a pair the rules decide
    taken = {key for item in existing for key in dataset.overlap_keys(item.sample)}
    dropped: dict[str, int] = {}
    candidates: list[tuple[pairs.Draft, dict[str, Any], dict[str, Any]]] = []
    for draft in drafts:
        ok, bad = pairs.rows(draft, batch, args.provenance)
        keys = dataset.overlap_keys(Sample.model_construct(**ok))
        if keys & taken:
            dropped["repeat"] = dropped.get("repeat", 0) + 1
            continue
        taken |= keys
        candidates.append((draft, ok, bad))
    try:
        located = _located(candidates)
        dataset.validate([*existing, *located])
    except dataset.DatasetError as exc:
        _err(str(exc))
        return 1
    samples = [item.sample for item in located]
    policy_text = _policy_text(args.policy)
    classes = pairs.check_reach(
        samples, settings, policy_file=args.policy, ps_ready=_ps_ready(samples)
    )
    counts = pairs.reach_counts(classes)
    trouble = {k: v for k, v in counts.items() if k in pairs.ENVIRONMENT_REASONS}
    entry: dict[str, Any] = {
        "date": args.date or datetime.datetime.now(datetime.UTC).date().isoformat(),
        "batch": batch,
        "drafted": len(drafts),
        "allow_fewer": bool(args.allow_fewer),
        "policy_sha256": pairs.text_sha256(policy_text),
        "settings_sha256": pairs.settings_sha256(settings),
        "written": False,
    }
    log = pairs.drafting_log(args.datasets, batch)
    if trouble:
        # nothing is left out because of the machine: the content reasons of this try are not
        # applied, nor said
        _log(log, {**entry, "environment": trouble})
        _err(f"the machine could not check every pair ({_counts_line(trouble)}): nothing was "
             "written and no pair was left out; run it again")  # fmt: skip
        return EXIT_ENVIRONMENT
    for name, count in counts.items():
        if name in pairs.CONTENT_REASONS:
            dropped[name] = dropped.get(name, 0) + count
    kept = [c for c in candidates if classes.get(pairs.ids(batch, c[0].number)[2]) == pairs.SENT]
    entry |= {"dropped": dict(sorted(dropped.items())), "kept": len(kept)}
    _say(f"{len(drafts)} drafted pair(s); {len(kept)} reach the model")
    _say(f"left out: {_counts_line(entry['dropped'])}")
    if not kept or (len(kept) < pairs.MIN_PAIRS and not args.allow_fewer):
        _log(log, entry)
        _err(
            f"{len(kept)} pair(s) reach the model, fewer than {pairs.MIN_PAIRS}: nothing was "
            "written (draft more on new topics" + (", or --allow-fewer)" if kept else ")")
        )
        return 1
    # the kept pairs are numbered 1, 2, ... in the order drafted: no gap says which line went
    # (the same drafts keep the same numbers; pairs added at the end come after them)
    renumbered = [
        (dataclasses.replace(draft, number=i), *pairs.rows(
            dataclasses.replace(draft, number=i), batch, args.provenance))
        for i, (draft, _, _) in enumerate(kept, start=1)
    ]  # fmt: skip
    try:
        final = _located(renumbered)
        dataset.validate([*existing, *final])
    except dataset.DatasetError as exc:
        _err(str(exc))
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for _, ok, bad in renumbered
                for r in (ok, bad)),
        encoding="utf-8",
        newline="\n",
    )  # fmt: skip
    frozen = pairs.frozen_policy(args.datasets, batch)
    frozen.parent.mkdir(parents=True, exist_ok=True)
    frozen.write_text(policy_text, encoding="utf-8", newline="\n")
    entry["written"] = True
    entry["batch_hash"] = dataset.batch_hash([item.sample for item in final], batch)
    _log(log, entry)
    _say(f"wrote {len(kept)} pair(s) to {out}; batch {batch} {entry['batch_hash'][:16]}")
    _say(f"the rules of the check are frozen in {frozen}")
    return 0


def _log(path: Path, entry: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    batch = args.check_batch or args.holdout
    if bool(args.check_batch) == bool(args.holdout):
        _err("give --holdout BATCH (with the drafted files) or --check-batch BATCH")
        return 1
    if not _BATCH.fullmatch(batch):
        _err("the batch is a short lowercase name")
        return 1
    if args.holdout and not args.input:
        _err("--holdout needs the drafted files")
        return 1
    if args.check_batch and args.input:
        _err("--check-batch takes no drafted files")
        return 1
    if args.check_batch and args.policy:
        _err("--check-batch checks a sealed batch under its frozen policy only: no --policy")
        return 1
    try:
        llm = _llm(args.llm_config)
    except ValueError as exc:
        _err(str(exc))
        return 1
    if args.check_batch:
        return check_batch(args, llm)
    return write_batch(args, llm)


if __name__ == "__main__":
    raise SystemExit(main())
