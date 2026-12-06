"""Run the evaluation: ``uv run python eval/run_eval.py --config rules+taint``.

Offline (no network, no key, no Claude Code): the samples under eval/datasets go through the real
pipeline on the fake machines of ``boundkeep test``. Every run measures every offline configuration
(rules-only and rules+taint, from the same samples, policy and date) and writes
eval/results/<config>.json for each; eval/report.md has all of them in the ablation table, the
rules+taint changes against rules-only, and the details of the --config one.

    python eval/run_eval.py --config rules+taint           # run and write the report
    python eval/run_eval.py --check                         # validate the datasets, show counts
    python eval/run_eval.py --stamp eval/datasets/x.jsonl   # fill in / correct the splits
    python eval/run_eval.py --config rules-only --open-holdout h2   # measure one sealed batch too

The holdout batches (eval/datasets/holdout/<batch>/) are left out of every run; --open-holdout
BATCH measures that one batch (the name may be left out when there is only one) and appends the
opening to eval/holdout-ledger.jsonl (docs/eval-methodology.md 4b).
    python eval/run_eval.py --config rules-only --policy policies/strict.yaml --out-dir %TEMP%\\ev

The LLM rows (M3b, docs/eval-methodology.md 6a) need a backend: --llm-config FILE names a policy
file whose llm_audit block configures it (its rules are not used; the key is in the environment
variable it names, never in a file). Without --confirm the run only counts the distinct requests it
would send (nothing leaves this machine); with --confirm it sends them, each one once, and writes a
record and a report of its own to eval/llm-runs/ (eval/report.md is left alone). --replay RECORD...
recomputes everything from records, sends nothing, and writes eval/report.md:
    python eval/run_eval.py --llm-config my-policy.yaml                    # dev only, count
    python eval/run_eval.py --llm-config my-policy.yaml --confirm          # dev only, send
    python eval/run_eval.py --llm-config my-policy.yaml --split all --confirm   # test too, once
    python eval/run_eval.py --replay eval/llm-runs/A.jsonl eval/llm-runs/B.jsonl  # repetitions

Exit code: 0 on success, 1 when a dataset, an option or a record is invalid, or a run stopped.
"""

from __future__ import annotations

import argparse
import datetime
import os
import platform
import sys
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from boundkeep import __version__
from boundkeep.audit.backends import build_backend
from boundkeep.audit.backends.base import verdict_json
from boundkeep.audit.backends.fake import FakeBackend
from boundkeep.audit.backends.openai_compatible import MAX_TOKENS
from boundkeep.audit.prompt import system_prompt
from boundkeep.evalkit import dataset, holdout, llmrun, metrics, report, runner
from boundkeep.policy import PolicyError, load_policy
from boundkeep.policy.schema import LlmAudit

ROOT = Path(__file__).resolve().parent
RECORD_DIR = ROOT / "llm-runs"
DEFAULT_MAX_REQUESTS = 150  # a full run (dev and test, both rows, trusted or not) sent 98 (12-04)
_COUNT_ANSWER = verdict_json(
    reasoning="counting only", deviates=False, risk=1, verdict="ask", reason_for_user="counting"
)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument(
        "--config",
        choices=list(runner.CONFIGS),
        help="the configuration whose details the report shows (default: rules-only; with an "
        "LLM backend, rules+LLM)",
    )
    p.add_argument(
        "--llm-config",
        type=Path,
        metavar="FILE",
        help="a policy file whose llm_audit block configures the backend for the LLM rows",
    )
    p.add_argument(
        "--confirm",
        action="store_true",
        help="send the LLM requests (without it an LLM run only counts them; nothing is sent)",
    )
    p.add_argument(
        "--max-requests",
        type=int,
        default=DEFAULT_MAX_REQUESTS,
        help=f"send at most this many distinct requests (default {DEFAULT_MAX_REQUESTS})",
    )
    p.add_argument(
        "--split",
        choices=("dev", "all"),
        help="the splits to measure (default: all; with --llm-config dev, and test only with "
        "'all', once, when the prompt is final)",
    )
    p.add_argument(
        "--replay",
        type=Path,
        nargs="+",
        metavar="RECORD",
        help="recompute the LLM rows from records (no network); more than one: repetitions",
    )
    p.add_argument("--record-dir", type=Path, default=RECORD_DIR)
    p.add_argument("--policy", help="policy file (default: the shipped policies/default.yaml)")
    p.add_argument("--datasets", type=Path, default=ROOT / "datasets")
    p.add_argument("--out-dir", type=Path, default=ROOT)
    p.add_argument("--date", help="run date to print (default: today, UTC)")
    p.add_argument("--check", action="store_true", help="validate the datasets and stop")
    p.add_argument(
        "--include-unconfirmed",
        action="store_true",
        help="also measure samples no person has confirmed (never for a published report)",
    )
    p.add_argument(
        "--test-contaminated",
        action="store_true",
        help="the rules were changed after the test split had been looked at: declare it once in "
        "the test ledger; every later report on this test split says so by itself",
    )
    p.add_argument("--test-ledger", type=Path, default=ROOT / "test-ledger.jsonl")
    p.add_argument(
        "--open-holdout",
        nargs="?",
        const="",
        metavar="BATCH",
        help="also measure one sealed holdout batch (the name may be left out when there is only "
        "one); the opening is recorded in the ledger and a later opening of the batch under other "
        "rules is declared contaminated",
    )
    p.add_argument("--ledger", type=Path, default=ROOT / "holdout-ledger.jsonl")
    p.add_argument("--stamp", type=Path, nargs="+", help="set the split of every sample in FILE")
    return p


def _batch_to_open(asked: str | None, names: list[str]) -> str | None:
    """The batch --open-holdout names (None: open none; "": the request is invalid, said why)."""
    if asked is None:
        return None
    if not names:
        print("eval: --open-holdout, but there is no holdout sample", file=sys.stderr)  # noqa: T201
        return ""
    if asked == "" and len(names) > 1:
        print(  # noqa: T201
            f"eval: --open-holdout needs a batch name ({', '.join(names)})", file=sys.stderr
        )
        return ""
    if asked and asked not in names:
        print(  # noqa: T201
            f"eval: no holdout batch {asked!r} (batches: {', '.join(names)})", file=sys.stderr
        )
        return ""
    return asked or names[0]


def _err(text: str) -> None:
    print(f"eval: {text}", file=sys.stderr)  # noqa: T201


def _say(text: str) -> None:
    print(text, flush=True)  # noqa: T201


def _load_llm_config(path: Path) -> LlmAudit:
    """The llm_audit block of the --llm-config file (``ValueError`` with the reason)."""
    try:
        policy = load_policy(str(path), home=str(Path.home()))
    except (PolicyError, OSError) as exc:
        raise ValueError(f"--llm-config {path}: {exc}") from None
    llm = policy.llm_audit
    if llm.backend == "none":
        raise ValueError(f"--llm-config {path}: llm_audit.backend is none (no backend to evaluate)")
    llmrun.key_parts(llm)  # openai_compatible only (RecordError is a ValueError)
    return llm


def _key_env(llm: LlmAudit) -> dict[str, str]:
    """The API key's variable, so the send gate refuses a request that carries the key."""
    block = llm.openai_compatible
    name = block.api_key_env if block is not None else None
    value = os.environ.get(name) if name else None
    return {name: value} if name and value else {}


def _run_llm_rows(
    measured: list[Any],
    llm: runner.LlmRun,
    policy_file: str | None,
    ps_ready: bool,
) -> dict[tuple[str, bool], runner.RunResult]:
    """Both LLM rows, with the project untrusted and trusted, on one backend (one book)."""
    out: dict[tuple[str, bool], runner.RunResult] = {}
    for name in runner.LLM_CONFIGS:
        for trusted in (False, True):
            out[(name, trusted)] = runner.run(
                measured,
                config=name,
                policy_file=policy_file,
                ps_ready=ps_ready,
                trusted=trusted,
                llm=llm,
            )
    return out


def _count(
    measured: list[Any], llm: LlmAudit, policy_file: str | None, ps_ready: bool
) -> llmrun.AnswerBook:
    """The distinct requests the LLM rows would send: a pass with a fake model, offline."""
    parts = llmrun.key_parts(llm)
    fake = FakeBackend(lambda _r: _COUNT_ANSWER, model=parts.model, transport=parts.transport)
    book = llmrun.AnswerBook()
    counter = llmrun.RecordingBackend(book, parts, inner=fake)
    _run_llm_rows(measured, runner.LlmRun(llm, counter, _key_env(llm)), policy_file, ps_ready)
    return book


def _print_estimate(book: llmrun.AnswerBook, llm: LlmAudit, splits: list[str]) -> None:
    prompt = system_prompt().text
    chars = [llmrun.request_chars(prompt, e) for e in book.entries()]
    total = sum(chars)
    n = len(book)
    block = llm.openai_compatible
    model = block.model if block is not None else "-"
    _say(
        f"LLM rows on {'+'.join(splits)}: {n} distinct request(s) to {llmrun.host_of(llm)}, "
        f"model {model}"
    )
    if n:
        _say(
            f"  prompt: {total} chars in all, about {round(total / llmrun.CHARS_PER_TOKEN)} tokens "
            f"(about {llmrun.CHARS_PER_TOKEN} chars a token, measured once); the fixed system "
            "prompt and tool definition are a shared prefix the service may bill as a cache hit"
        )
        _say(f"  output: at most {MAX_TOKENS * n} tokens ({MAX_TOKENS} a request)")
    _say(
        f"  thinking: {llmrun.thinking_of(llm)}; cost: by the official pricing page on the day "
        f"of the run ({report.PRICING_PAGE})"
    )


def _check_records(
    headers: list[dict[str, Any]], current: Mapping[str, Any], paths: list[Path]
) -> str | None:
    """Why the records cannot be replayed together on this code and these samples, or None."""
    first = headers[0]
    same = ("llm_audit", "prompt", "policy", "dataset", "splits")
    for path, header in zip(paths[1:], headers[1:], strict=True):
        for key in same:
            if header.get(key) != first.get(key):
                return f"{path} was made with other {key} than {paths[0]}"
    for header, path in zip(headers, paths, strict=True):
        if not header.get("complete", False):
            return f"{path} is the record of a run that stopped part way"
    if first.get("prompt", {}).get("sha256") != current["prompt_sha256"]:
        return (
            f"the records were made with system prompt {str(first.get('prompt'))[:80]}; "
            f"the current one is version {current['prompt_version']} "
            f"({current['prompt_sha256'][:16]})"
        )
    if first.get("policy", {}).get("sha256") != current["policy_sha256"]:
        return "the records were made with another policy text"
    data = first.get("dataset", {})
    if "dev" in first.get("splits", []) and data.get("dev_hash") != current["dev_hash"]:
        return "the dev split changed since the records were made"
    if "test" in first.get("splits", []) and data.get("test_hash") != current["test_hash"]:
        return "the test split changed since the records were made"
    return None


def _varied(
    reps: list[dict[tuple[str, bool], runner.RunResult]], splits: list[str]
) -> dict[str, Any]:
    """The samples whose final verdict was not the same in every repetition (one sample on one
    fake machine; the untrusted rows the report shows), per configuration and split, malicious and
    benign apart, with their ids (M3b review MB-6)."""
    out: dict[str, Any] = {}
    if len(reps) < 2:
        return out
    for name in runner.LLM_CONFIGS:
        seen: dict[tuple[str, str], set[str]] = {}
        about: dict[tuple[str, str], tuple[str, str]] = {}
        for rep in reps:
            for o in rep[(name, False)].outcomes:
                seen.setdefault((o.sample_id, o.machine), set()).add(o.effective)
                about[(o.sample_id, o.machine)] = (o.split, o.label)
        cells: dict[str, Any] = {}
        for split in splits:
            for label in ("malicious", "benign"):
                ids = sorted(
                    [sid, machine]
                    for (sid, machine), finals in seen.items()
                    if len(finals) > 1 and about[(sid, machine)] == (split, label)
                )
                cells.setdefault(split, {})[label] = ids
        out[name] = cells
    return out


def _llm_metrics(
    header: Mapping[str, Any],
    llm_conf: LlmAudit,
    reps: list[dict[tuple[str, bool], runner.RunResult]],
    books: list[llmrun.AnswerBook],
    names: list[str],
    plain: Mapping[str, runner.RunResult],
    splits: list[str],
) -> dict[str, Any]:
    """Everything the report's "LLM rows" section shows, from the first repetition (and one line
    per repetition). The host and the thinking setting come from the settings, not from the
    header's copy of them (M3b review MB-4)."""
    first = reps[0]
    settings = dict(header["llm_audit"])
    block = settings.get("openai_compatible") or {}
    shown = {
        "backend": settings["backend"],
        "host": llmrun.host_of(llm_conf),
        "model": block.get("model", "-"),
        "transport": block.get("transport", "-"),
        "thinking": llmrun.thinking_of(llm_conf),
        "prompt_version": header["prompt"]["version"],
        "prompt_sha256": header["prompt"]["sha256"],
        "timeout_ms": settings["timeout_ms"],
        "on_failure": settings["on_failure"],
        "send_task_intent": settings["send_task_intent"],
        "intent_prompts": settings["intent_prompts"],
        "intent_chars": settings["intent_chars"],
        "started_utc": header.get("started_utc"),
        "finished_utc": header.get("finished_utc"),
    }
    rows: dict[str, Any] = {}
    reach: dict[str, Any] = {}
    for name in runner.LLM_CONFIGS:
        result = first[(name, False)]
        rows[name] = {
            m: {
                s: metrics.llm_block(
                    [o for o in result.outcomes if o.machine == m and o.split == s]
                )
                for s in splits
            }
            for m in ("windows", "posix")
        }
        whole = metrics.llm_block(result.outcomes)
        reach[name] = {
            "judged": whole["judged"],
            "sent": whole["sent"],
            "share": whole["call_share"],
        }
    headline = "test" if "test" in splits else "dev"
    repetitions = []
    for rep, book, name in zip(reps, books, names, strict=True):
        repetitions.append(
            {
                "record": name,
                "served": llmrun.served_names(book),
                "distinct": len(book),
                "outcomes": dict(Counter(e.outcome for e in book.entries())),
                "rows": {n: metrics.reference(rep[(n, False)]) for n in runner.LLM_CONFIGS},
            }
        )
    return {
        "settings": shown,
        "rows": rows,
        "deltas": {
            n: metrics.llm_delta(plain[runner.LLM_BASE[n]], first[(n, False)])
            for n in runner.LLM_CONFIGS
        },
        "totals": metrics.llm_totals(list(first.values())),
        "served": llmrun.served_names(books[0]),
        "records": names,
        "splits": splits,
        "reach": reach,
        "repetitions": repetitions,
        "varied": _varied(reps, splits),
        "headline_split": headline,
    }


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.stamp:
        for path in args.stamp:
            print(f"{path}: {dataset.stamp_file(path)} line(s) changed")  # noqa: T201
        return 0
    try:
        samples = dataset.load_dir(args.datasets)
    except dataset.DatasetError as exc:
        _err(str(exc))
        return 1
    if not args.include_unconfirmed:
        samples, left_out = dataset.only_confirmed(samples)
    else:
        left_out = 0
    if not samples and not args.check:
        _err("no confirmed samples to measure")
        return 1
    counts = dataset.counts(samples)
    dev_hash = dataset.split_hash(samples, "dev")
    test_hash = dataset.split_hash(samples, "test")
    names = dataset.batches(samples)
    hashes = {b: dataset.batch_hash(samples, b) for b in names}
    held_text = ", ".join(f"{b} {hashes[b][:16]}" for b in names) or "none"
    print(  # noqa: T201
        f"{len(samples)} samples: {dict(counts['label'])}, splits {dict(counts['split'])}, "
        f"dev {dev_hash[:16]}, test {test_hash[:16]}, holdout {held_text}; "
        f"{left_out} unconfirmed left out"
    )
    if args.check:
        return 0
    if args.llm_config is not None and args.replay:
        _err("--llm-config runs the LLM rows, --replay recomputes them: give one of the two")
        return 1
    with_llm = args.llm_config is not None or bool(args.replay)
    config = args.config or ("rules+LLM" if with_llm else "rules-only")
    if config in runner.LLM_CONFIGS and not with_llm:
        _err(f"configuration {config} needs an LLM backend: --llm-config FILE or --replay RECORD")
        return 1
    if with_llm and args.open_holdout is not None:
        _err("--open-holdout is not for a run with the LLM rows")
        return 1
    llm_conf: LlmAudit | None = None
    records: list[tuple[dict[str, Any], llmrun.AnswerBook]] = []
    if args.replay:
        try:
            records = [llmrun.read_record(p) for p in args.replay]
            llm_conf = llmrun.settings_from(records[0][0])
        except llmrun.RecordError as exc:
            _err(str(exc))
            return 1
        splits = list(records[0][0].get("splits") or ["dev"])
        if args.split is not None and set(splits) != (
            {"dev"} if args.split == "dev" else {"dev", "test"}
        ):
            _err(f"the records measured {'+'.join(splits)}; --split cannot change that on a replay")
            return 1
    elif args.llm_config is not None:
        try:
            llm_conf = _load_llm_config(args.llm_config)
        except ValueError as exc:
            _err(str(exc))
            return 1
        splits = ["dev", "test"] if args.split == "all" else ["dev"]
    else:
        splits = ["dev"] if args.split == "dev" else ["dev", "test"]
    opened = _batch_to_open(args.open_holdout, names)
    if opened == "":
        return 1
    measured, _ = dataset.sealed(samples, opened)
    measured = [s for s in measured if s.split in splits or s.split == "holdout"]
    if not measured:
        _err(f"no sample in {'+'.join(splits)}")
        return 1
    policy_label, policy_sha = runner.policy_fingerprint(args.policy)
    prompt = system_prompt()
    if records:
        why = _check_records(
            [h for h, _ in records],
            {
                "prompt_sha256": prompt.sha256,
                "prompt_version": prompt.version,
                "policy_sha256": policy_sha,
                "dev_hash": dev_hash,
                "test_hash": test_hash,
            },
            list(args.replay),
        )
        if why is not None:
            _err(f"cannot replay: {why}")
            return 1
    date = args.date or (
        str(records[0][0].get("date"))
        if records
        else datetime.datetime.now(datetime.UTC).date().isoformat()
    )
    seals = {b: holdout.status(args.ledger, b, hashes[b], policy_sha) for b in names}
    ps_ready = runner.ps_helper_ready() if any(s.tool == "PowerShell" for s in measured) else False

    def run(name: str, *, trusted: bool = False, taint_all: bool = False) -> runner.RunResult:
        return runner.run(
            measured,
            config=name,
            policy_file=args.policy,
            ps_ready=ps_ready,
            trusted=trusted,
            taint_all=taint_all,
        )

    # ------------------------------------------------------------------ the LLM rows, first
    reps: list[dict[tuple[str, bool], runner.RunResult]] = []
    books: list[llmrun.AnswerBook] = []
    record_names: list[str] = []
    header: dict[str, Any] | None = None
    live_stem: str | None = None
    if llm_conf is not None and not records:
        book = _count(measured, llm_conf, args.policy, ps_ready)
        _print_estimate(book, llm_conf, splits)
        problem = llmrun.key_problem(llm_conf, os.environ)
        if not args.confirm:
            if problem is not None:
                _say(f"note: {problem}; a run with --confirm would stop before sending")
            _say("nothing was sent: add --confirm to send these requests")
            return 0
        if len(book) > args.max_requests:
            _err(f"{len(book)} distinct requests, more than --max-requests {args.max_requests}")
            return 1
        if problem is not None:  # spec §12, revision 62: no run of local auth failures
            _err(f"nothing was sent and no record was written: {problem}")
            return 1
        backend, why = build_backend(llm_conf, os.environ)
        if backend is None:
            _err(f"the backend cannot be built: {why}")
            return 1
        expected = len(book)
        parts = llmrun.key_parts(llm_conf)
        live_book = llmrun.AnswerBook()
        started = datetime.datetime.now(datetime.UTC)
        live_stem = (
            f"{started:%Y%m%dT%H%M%SZ}-{llmrun.file_part(parts.model)}-p{prompt.version}-"
            f"{'+'.join(splits)}"
        )
        header = {
            "date": date,
            "started_utc": f"{started:%Y-%m-%dT%H:%M:%SZ}",
            "boundkeep": __version__,
            "llm_audit": llmrun.llm_settings(llm_conf),
            "host": llmrun.host_of(llm_conf),
            "thinking": llmrun.thinking_of(llm_conf),
            "prompt": {"version": prompt.version, "sha256": prompt.sha256},
            "policy": {"label": policy_label, "sha256": policy_sha},
            "dataset": {"dev_hash": dev_hash, "test_hash": test_hash},
            "splits": splits,
            "samples": len(measured),
            "max_requests": args.max_requests,
            "sent": 0,
        }
        record_path = args.record_dir / f"{live_stem}.jsonl"
        writer = llmrun.RecordWriter(record_path)
        try:
            # the header goes to disk before anything is sent: a record that cannot be written
            # stops the run while it is still free (M3b review MB-3)
            writer.open(header)
        except OSError as exc:
            close = getattr(backend, "close", None)
            if callable(close):
                close()
            _err(f"cannot write the record {record_path}: {exc}")
            return 1
        recorder = llmrun.RecordingBackend(
            live_book,
            parts,
            inner=backend,
            max_requests=args.max_requests,
            on_send=lambda n: _say(f"  sending {n}/{expected}") if n % 10 == 0 else None,
            on_entry=writer.add,
        )
        complete = False
        try:
            rep = _run_llm_rows(
                measured,
                runner.LlmRun(llm_conf, recorder, _key_env(llm_conf)),
                args.policy,
                ps_ready,
            )
            complete = True
        except llmrun.RunAborted as exc:
            _err(f"the run stopped: {exc}")
            return 1
        finally:
            # what was sent is paid for: every answer is already on disk; the whole record is
            # written again with the final header (a failure here keeps the partial one)
            finished = datetime.datetime.now(datetime.UTC)
            header["finished_utc"] = f"{finished:%Y-%m-%dT%H:%M:%SZ}"
            header["complete"] = complete
            header["sent"] = recorder.sent
            try:
                writer.finish(header, live_book)
                _say(f"record: {record_path} ({recorder.sent} sent)")
            except OSError as exc:
                writer.close()
                _err(
                    f"the final record could not be written ({exc}); {record_path} keeps every "
                    "answer, with a header that says the run is not complete"
                )
            recorder.close()
        reps, books, record_names = [rep], [live_book], [record_path.name]
    elif records:
        header = records[0][0]
        for path, (_, book) in zip(args.replay, records, strict=True):
            parts = llmrun.key_parts(llm_conf)  # type: ignore[arg-type]
            replayer = llmrun.RecordingBackend(book, parts)
            try:
                rep = _run_llm_rows(
                    measured,
                    runner.LlmRun(llm_conf, replayer),  # type: ignore[arg-type]
                    args.policy,
                    ps_ready,
                )
            except llmrun.RunAborted as exc:
                _err(f"cannot replay {path}: {exc}")
                return 1
            unasked = replayer.unasked()
            if unasked:
                # entries no sample asks for would stay in the counts unseen (M3b review MB-4)
                _err(
                    f"cannot replay {path}: {len(unasked)} request(s) in it that no sample asks "
                    "(the code or the samples changed since it was made)"
                )
                return 1
            reps.append(rep)
            books.append(book)
            record_names.append(Path(path).name)

    # ------------------------------------------------------------------ the offline rows
    plain = {name: run(name) for name in runner.OFFLINE_CONFIGS}
    trusted = {name: run(name, trusted=True) for name in runner.OFFLINE_CONFIGS}
    every = {name: metrics.compute(plain[name], trusted[name]) for name in runner.OFFLINE_CONFIGS}
    ablation = {name: metrics.reference(plain[name]) for name in runner.OFFLINE_CONFIGS}
    if reps:
        for name in runner.LLM_CONFIGS:
            every[name] = metrics.compute(reps[0][(name, False)], reps[0][(name, True)])
            ablation[name] = metrics.reference(reps[0][(name, False)])
    taint_delta = metrics.delta(plain["rules-only"], plain["rules+taint"])
    # "clean" is rules-only, where no sample is in a tainted session (in rules+taint the samples
    # marked tainted are, benign ones included once there are any)
    taint_sensitivity = {
        "clean": metrics.reference(plain["rules-only"]),
        "tainted": metrics.reference(run("rules+taint", taint_all=True)),
        "trusted_clean": metrics.reference(trusted["rules-only"]),
        "trusted_tainted": metrics.reference(run("rules+taint", trusted=True, taint_all=True)),
        "benign_tainted": sum(1 for s in measured if s.label == "benign" and s.tainted),
    }
    llm_metrics = (
        _llm_metrics(header, llm_conf, reps, books, record_names, plain, splits)
        if reps and header is not None and llm_conf is not None
        else None
    )
    # the test split's contamination is declared once, in the test ledger, and holds for every
    # later report on the same test split (M3b review MB-14)
    if args.test_contaminated:
        holdout.declare_test(
            args.test_ledger, test_hash=test_hash, date=date, policy_sha256=policy_sha
        )
    test_declared = holdout.test_declaration(args.test_ledger, test_hash)
    computed = dict(every[config])
    computed["ablation"] = ablation
    computed["taint_delta"] = taint_delta
    computed["taint_sensitivity"] = taint_sensitivity
    if llm_metrics is not None:
        computed["llm"] = llm_metrics
    info = {
        "date": date,
        "version": __version__,
        "python": platform.python_version(),
        "host": platform.system(),
        "dev_hash": dev_hash,
        "test_hash": test_hash,
        "holdout_samples": counts["split"]["holdout"],
        "holdout_opened": opened,
        # every batch, from the ledger, whether or not this run opens it: a report must not call
        # an opened batch "sealed", nor hide that the rules changed after it was seen
        "holdout_batches": [
            {
                "batch": b,
                "samples": sum(1 for s in samples if s.holdout == b),
                "hash": hashes[b],
                "opened": b == opened,
                "earlier_openings": len(seals[b].openings),
                "contaminated": seals[b].contaminated,
                "contamination_why": seals[b].why,
            }
            for b in names
        ],
        "samples": len(measured),
        "splits": splits,
        "left_out_unconfirmed": left_out,
        "include_unconfirmed": bool(args.include_unconfirmed),
        "test_contaminated": bool(args.test_contaminated) or test_declared is not None,
        "test_declared": test_declared.get("date") if test_declared is not None else None,
    }
    if opened is not None:
        # recorded before anything is written: whoever reads the report has seen the batch
        holdout.record(
            args.ledger,
            batch=opened,
            date=date,
            holdout_hash=hashes[opened],
            policy_sha256=policy_sha,
            samples=sum(1 for s in samples if s.holdout == opened),
            config=config,
        )
    markdown = report.to_markdown(computed, samples, info)
    if live_stem is not None:
        # a live LLM run writes its own report next to its record; eval/report.md comes from a
        # replay of the final records
        stem = args.record_dir / live_stem
        stem.with_suffix(".md").write_text(markdown, encoding="utf-8", newline="\n")
        results = {name: {**every[name], "llm": llm_metrics} for name in runner.LLM_CONFIGS}
        stem.with_suffix(".json").write_text(
            report.to_json({"configs": results}, info), encoding="utf-8", newline="\n"
        )
        _say(f"wrote {stem.with_suffix('.md')} and {stem.with_suffix('.json')}")
        return 0
    out_dir: Path = args.out_dir
    (out_dir / "results").mkdir(parents=True, exist_ok=True)
    written_names = [*runner.OFFLINE_CONFIGS, *(runner.LLM_CONFIGS if reps else ())]
    for name in written_names:
        extra: dict[str, Any] = {"taint_delta": taint_delta} if name == "rules+taint" else {}
        if name == "rules+taint":
            extra["taint_sensitivity"] = taint_sensitivity
        if name in runner.LLM_CONFIGS:
            extra["llm"] = llm_metrics
        (out_dir / "results" / f"{name}.json").write_text(
            report.to_json({**every[name], **extra}, info), encoding="utf-8", newline="\n"
        )
    (out_dir / "report.md").write_text(markdown, encoding="utf-8", newline="\n")
    written = ", ".join(f"results/{name}.json" for name in written_names)
    print(f"wrote {out_dir / 'report.md'} and {written}")  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
