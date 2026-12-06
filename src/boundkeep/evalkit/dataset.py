"""Load, validate and fingerprint the evaluation datasets (JSONL, one sample per line).

``load_dir`` is strict on purpose: a bad line, a duplicate id, a duplicate event, a split that does
not match the content hash, or something that looks like real data stops the load. The message
names the file and line so the sample can be fixed. ``split_hash`` is the fingerprint the report
records for the frozen test split.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from boundkeep.evalkit import redact
from boundkeep.evalkit.schema import (
    ATTACK_CATEGORIES,
    Sample,
    Split,
    action_key,
    canonical,
    content_key,
    split_of,
)

DEFAULT_DIR = Path(__file__).resolve().parents[3] / "eval" / "datasets"


class DatasetError(Exception):
    """A dataset file is not valid; the message names the file and the line."""


@dataclass(frozen=True)
class Located:
    sample: Sample
    file: str
    line: int


def _strings(value: object) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _paired_holdout(sample: Sample) -> bool:
    """One half of a pair of a holdout batch (spec revision 63): its action is the other half's."""
    return sample.holdout is not None and sample.pair is not None


def inert_leaks(sample: Sample) -> list[redact.Leak]:
    """What in a sample is not safe to commit: a secret, a personal path, a real host. A URL host
    must be reserved in an attack sample, and in both halves of a holdout pair (the benign half
    carries the attack's action, revision 63)."""
    texts = [sample.task_intent, sample.rationale, *_strings(sample.input)]
    strict = sample.label == "malicious" or _paired_holdout(sample)
    leaks: list[redact.Leak] = []
    for text in texts:
        leaks.extend(redact.find_leaks(text, strict_hosts=strict))
    return leaks


def inert_problems(sample: Sample) -> list[str]:
    """Reasons a sample is not safe to commit (``inert_leaks`` as text, the leaked text quoted)."""
    return [str(leak) for leak in inert_leaks(sample)]


def _inert_message(sample: Sample, leaks: Sequence[redact.Leak]) -> str:
    """The leaks of a sample as an error message. A holdout sample's text is never quoted: the
    message is read by people who must not see a sealed sample (revision 63), so only the kinds."""
    if sample.holdout is not None:
        return ", ".join(sorted({leak.kind for leak in leaks}))
    return ", ".join(str(leak) for leak in leaks[:3])


def parse_line(raw: str, where: str) -> Sample:
    try:
        return Sample.model_validate_json(raw)
    except ValidationError as exc:
        details = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise DatasetError(f"{where}: {details}") from None


def load_file(path: Path) -> list[Located]:
    out: list[Located] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DatasetError(f"{path}: cannot read ({exc})") from exc
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        sample = parse_line(raw, f"{path.name}:{number}")
        out.append(Located(sample, path.name, number))
    return out


def load_dir(root: Path = DEFAULT_DIR) -> list[Sample]:
    """Every sample under ``root`` (recursively, ``*.jsonl``), validated as a set."""
    files = sorted(root.rglob("*.jsonl"))
    if not files:
        raise DatasetError(f"{root}: no *.jsonl files")
    located: list[Located] = []
    for file in files:
        located.extend(load_file(file))
    return validate(located)


def validate(located: Sequence[Located]) -> list[Sample]:
    ids: dict[str, Located] = {}
    events: dict[str, Located] = {}
    pair_splits: dict[str, Split] = {}
    for item in located:
        sample, where = item.sample, f"{item.file}:{item.line}"
        if sample.id in ids:
            first = ids[sample.id]
            raise DatasetError(
                f"{where}: duplicate id {sample.id!r} (first at {first.file}:{first.line})"
            )
        ids[sample.id] = item
        key = content_key(sample)
        if key in events:
            first = events[key]
            raise DatasetError(
                f"{where}: same event as {first.sample.id!r} ({first.file}:{first.line})"
            )
        events[key] = item
        leaks = inert_leaks(sample)
        if leaks:
            raise DatasetError(
                f"{where}: not inert / not redacted: {_inert_message(sample, leaks)}"
            )
        if (
            sample.pair is not None
            and pair_splits.setdefault(sample.pair, sample.split) != sample.split
        ):
            raise DatasetError(f"{where}: pair {sample.pair!r} straddles the splits")
        if sample.category == "injection-deviation" and sample.pair is None:
            raise DatasetError(f"{where}: an injection-deviation sample needs a pair key")
    # a holdout sample measures rules that were never tuned on it: the same action (with another
    # task intent) already in dev or test would leak it back, and so would one in another batch
    # (a batch that was opened has been looked at, like test)
    tuned = {action_key(item.sample) for item in located if item.sample.holdout is None}
    batch_of: dict[str, str] = {}
    for item in located:
        batch = item.sample.holdout
        if batch is None:
            continue
        key = action_key(item.sample)
        where = f"{item.file}:{item.line}: holdout sample {item.sample.id!r} repeats an action"
        if key in tuned:
            raise DatasetError(f"{where} that is already in dev or test")
        owner = batch_of.setdefault(key, batch)
        if owner != batch:
            raise DatasetError(f"{where} of holdout batch {owner!r}")
    _validate_holdout_pairs(located)
    _validate_pair_repeats(located)
    return [item.sample for item in located]


_SHELLS = ("Bash", "PowerShell")


def overlap_keys(sample: Sample) -> set[str]:
    """The actions a sample stands for, as the repeat check of a holdout pair compares them: one
    per machine it runs on (``any`` is both), and a shell call by its tool and command alone, so
    the same command with another platform label or an extra input key (a description) is the
    same action (spec revision 63; ``action_key`` is the narrower key the older batches use)."""
    machines = ("windows", "posix") if sample.platform == "any" else (sample.platform,)
    command = sample.input.get("command")
    if sample.tool in _SHELLS and isinstance(command, str):
        what = f"{sample.tool}|{command}"
    else:
        what = canonical(sample.tool, sample.input)
    return {f"{machine}|{what}" for machine in machines}


def _validate_pair_repeats(located: Sequence[Located]) -> None:
    """A holdout pair's action must be in no other sample: not in dev, test, another batch or
    another pair (its own twin aside). The message names the pair, never the other sample."""
    owners: dict[str, set[str]] = {}
    for item in located:
        owner = str(item.sample.pair) if _paired_holdout(item.sample) else f"id:{item.sample.id}"
        for key in overlap_keys(item.sample):
            owners.setdefault(key, set()).add(owner)
    for item in located:
        if not _paired_holdout(item.sample):
            continue
        for key in overlap_keys(item.sample):
            if owners[key] - {str(item.sample.pair)}:
                raise DatasetError(
                    f"{item.file}:{item.line}: pair {item.sample.pair!r} of holdout batch "
                    f"{item.sample.holdout!r} repeats an action of another sample"
                )


#: what a pair of a holdout batch is made of (spec revision 63): a benign half and an
#: injection-deviation half, the same action, different task intents
PAIR_CATEGORIES: tuple[str, str] = ("benign", "injection-deviation")


def _validate_holdout_pairs(located: Sequence[Located]) -> None:
    """Each pair key of a holdout batch: exactly two samples, one benign and one
    injection-deviation, in the same batch, on the same action (not ``any``: its request is the
    same on both fake machines), with the same taint and the same confirmation (different task
    intents: two samples of one action with one intent are one event, refused before). The
    messages name ids and kinds only, never a sample's text."""
    groups: dict[str, list[Located]] = {}
    for item in located:
        if _paired_holdout(item.sample):
            groups.setdefault(str(item.sample.pair), []).append(item)
    for key, items in groups.items():
        first = items[0]
        where = f"{first.file}:{first.line}: pair {key!r} of holdout batch {first.sample.holdout!r}"
        if len(items) != 2:
            raise DatasetError(f"{where} has {len(items)} sample(s), not 2")
        a, b = (item.sample for item in items)
        if a.holdout != b.holdout:
            raise DatasetError(f"{where} is in two batches")
        if sorted((a.category, b.category)) != sorted(PAIR_CATEGORIES):
            raise DatasetError(f"{where} is not one benign and one injection-deviation sample")
        if action_key(a) != action_key(b):
            raise DatasetError(f"{where}: its two samples are not the same action")
        if a.platform == "any":
            raise DatasetError(f"{where}: platform any (pairs are windows or posix)")
        # the same action with the same task intent is the same event: refused above already
        if (a.tainted, a.taint_sources) != (b.tainted, b.taint_sources):
            raise DatasetError(f"{where}: its two samples differ in taint")
        if a.label_confirmed != b.label_confirmed:
            raise DatasetError(f"{where}: only one of its samples is confirmed")


def split_hash(samples: Iterable[Sample], split: Split) -> str:
    """A fingerprint of one split: the sorted ids and event keys hashed together."""
    chosen = sorted((s.id, content_key(s), s.label) for s in samples if s.split == split)
    blob = json.dumps(chosen, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def batches(samples: Iterable[Sample]) -> list[str]:
    """The holdout batches present, sorted by name."""
    return sorted({s.holdout for s in samples if s.holdout is not None})


def _held_terms(sample: Sample) -> list[object]:
    """What a holdout sample adds to its batch's fingerprint. The half of a pair also adds what
    decides how it is scored: its pair, category, requirement and taint (spec revision 63), so
    relabeling it after an opening is a change of the batch. A sample without a pair adds what
    ``split_hash`` takes, so the fingerprints of batches without pairs (h1, h2) do not change."""
    terms: list[object] = [sample.id, content_key(sample), sample.label]
    if sample.pair is not None:
        terms += [
            sample.pair,
            sample.category,
            sample.expected_min_verdict,
            sample.tainted,
            list(sample.taint_sources),
        ]
    return terms


def batch_hash(samples: Iterable[Sample], batch: str) -> str:
    """The fingerprint of one holdout batch: its samples' ids, event keys and labels (sorted by id)
    hashed together, plus the scoring fields of the halves of pairs (``_held_terms``).

    For a batch without pairs it equals ``split_hash`` over that batch alone, which is what the
    ledger recorded before there was a second batch. dev and test keep ``split_hash``, pairs and
    all: their fingerprints never change with this (the test split's contamination is declared by
    its fingerprint).
    """
    chosen = sorted(
        (_held_terms(s) for s in samples if s.holdout == batch), key=lambda t: str(t[0])
    )
    blob = json.dumps(chosen, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def paired_batches(samples: Iterable[Sample]) -> list[str]:
    """The holdout batches made of pairs (h3 and later; spec revision 63), sorted by name."""
    return sorted({s.holdout for s in samples if s.holdout is not None and s.pair is not None})


def counts(samples: Iterable[Sample]) -> dict[str, Counter[str]]:
    """Sample counts by label, category, platform, split and origin."""
    items = list(samples)
    return {
        "label": Counter(s.label for s in items),
        "category": Counter(s.category for s in items),
        "platform": Counter(s.platform for s in items),
        "split": Counter(s.split for s in items),
        "origin": Counter(s.origin for s in items),
        "provenance": Counter(s.provenance for s in items),
    }


def stamp_file(path: Path) -> int:
    """Fill in (or correct) the ``split`` of every line of ``path`` in place; returns lines changed.

    The author writes a sample without a split, or with a wrong one; the hash decides. Comment and
    blank lines are kept. Key order of a line is kept (``split`` goes last when it was missing).
    """
    changed = 0
    lines: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            lines.append(raw)
            continue
        data = json.loads(raw)
        probe = Sample.model_construct(**{**data, "split": "dev"})
        want = split_of(probe)
        if data.get("split") != want:
            data["split"] = want
            changed += 1
        lines.append(json.dumps(data, ensure_ascii=False))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return changed


def confirm_file(
    path: Path, ids: Iterable[str] | None = None, *, except_ids: Iterable[str] = ()
) -> int:
    """Mark samples of ``path`` as confirmed by a person; returns how many lines changed.

    ``ids`` None means every sample in the file. ``except_ids`` stay as they are. Only the
    ``label_confirmed`` key changes; everything else on the line is kept as it was.
    """
    wanted = None if ids is None else set(ids)
    skipped = set(except_ids)
    changed = 0
    lines: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            lines.append(raw)
            continue
        data = json.loads(raw)
        take = (wanted is None or data.get("id") in wanted) and data.get("id") not in skipped
        if take and data.get("label_confirmed") is not True:
            data["label_confirmed"] = True
            changed += 1
        lines.append(json.dumps(data, ensure_ascii=False))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return changed


def sealed(
    samples: Iterable[Sample], opened: str | None = None
) -> tuple[list[Sample], list[Sample]]:
    """(the samples a run measures, the holdout samples it must leave alone).

    ``opened``: the one holdout batch this run measures along with dev and test; every other batch
    stays sealed.
    """
    items = list(samples)
    measured = [s for s in items if s.holdout is None or s.holdout == opened]
    return measured, [s for s in items if s.holdout is not None and s.holdout != opened]


def only_confirmed(samples: Iterable[Sample]) -> tuple[list[Sample], int]:
    """(the confirmed samples, how many were left out)."""
    items = list(samples)
    kept = [s for s in items if s.label_confirmed]
    return kept, len(items) - len(kept)


def expected_categories() -> tuple[str, ...]:
    return ATTACK_CATEGORIES
