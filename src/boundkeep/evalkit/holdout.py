"""The holdout ledger: every time a sealed holdout batch is measured, a line is appended.

The holdout gives the one unbiased number for rules that were never tuned on it. That only holds
until somebody has seen its results and changes the rules afterwards, so ``run_eval.py
--open-holdout BATCH`` records each opening (batch, date, batch fingerprint, policy fingerprint)
in ``eval/holdout-ledger.jsonl``, a file that is committed with the results. A later opening of
the same batch under another policy, or of a batch whose samples changed after it was opened, is
declared contaminated in the report automatically; nobody has to remember to pass a flag. Each
batch has its own history: opening h1 again says nothing about h2.

An opening with the LLM rows (spec revision 63) also records what the model was asked under
(``llm``: the prompt, the tool definition, the ``llm_audit`` settings and the code that rules on
the answers, as hashes, with the record's name and start), before its first request is sent, and a
closing line when the run ends (``kind: closed``: the record, whether it is complete, how many
valid answers came, the hash of the requests it really asked). A later LLM look at the batch under
another prompt, tool definition, settings, requests or ruling is declared contaminated too; an
opening that got no valid answer does not count.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: the ledger named no batch while there was only one; those lines are h1's
UNNAMED_BATCH = "h1"
#: the kind of the line written when an LLM opening ends (the others are openings)
CLOSED = "closed"
#: what makes two LLM looks at a batch the same look, and how a change is said in the report. The
#: opening line has all but the requests; the closing line has the requests the run really asked
LLM_FIELDS: dict[str, str] = {
    "prompt_sha256": "the system prompt",
    "tool_sha256": "the tool definition sent with each request",
    "settings_sha256": "the llm_audit settings",
    "requests_sha256": "the requests",
    "ruling_sha256": "the code that rules on the answers",
}


@dataclass(frozen=True)
class Status:
    openings: tuple[dict[str, Any], ...]  # earlier openings of the batch, oldest first
    contaminated: bool
    why: str = ""
    # every LLM opening of the batch in the ledger (not only the earlier ones: a report lists them
    # all, so a replay of chosen runs shows the others), each with its closing line folded in
    llm_openings: tuple[dict[str, Any], ...] = ()


def batch_of(entry: dict[str, Any]) -> str:
    return str(entry.get("batch", UNNAMED_BATCH))


def _started(entry: Mapping[str, Any]) -> str | None:
    llm = entry.get("llm")
    value = llm.get("started_utc") if isinstance(llm, dict) else None
    return value if isinstance(value, str) else None


def _record_of(entry: Mapping[str, Any]) -> str | None:
    llm = entry.get("llm")
    value = llm.get("record") if isinstance(llm, dict) else None
    return value if isinstance(value, str) else None


def read(path: Path, batch: str | None = None) -> list[dict[str, Any]]:
    """The recorded lines (of ``batch`` only, when given; none when there is no ledger yet)."""
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            entry = json.loads(raw)
            if batch is None or batch_of(entry) == batch:
                out.append(entry)
    return out


def llm_openings(path: Path, batch: str) -> tuple[dict[str, Any], ...]:
    """Every LLM opening of ``batch`` in the ledger, oldest first, each with its closing line
    folded in (``complete``, ``ok``, ``requests_sha256``; None when it has none)."""
    entries = read(path, batch)
    closed = {
        str(e.get("record")): e for e in entries if e.get("kind") == CLOSED and e.get("record")
    }
    return tuple(
        _with_closing(e, closed)
        for e in entries
        if e.get("kind") != CLOSED and isinstance(e.get("llm"), dict)
    )


def status(
    path: Path,
    batch: str,
    holdout_hash: str,
    policy_sha256: str,
    *,
    llm: Mapping[str, str] | None = None,
    until: str | None = None,
    exclude: str | None = None,
    records: Sequence[str] = (),
) -> Status:
    """Whether measuring ``batch`` now is still the first, clean look at it.

    Contaminated when an earlier opening of the batch was made under a different policy text (the
    rules may have been changed after its results were seen) or of other samples (samples were
    added, removed or relabeled after it had been opened).

    ``llm``: what this run's LLM look is made of (some or all of ``LLM_FIELDS``). An earlier LLM
    opening that got at least one valid answer and differs in one of the fields given is a
    contamination too (spec revision 63); the requests are compared with what its closing line
    says. A run that does not open the batch gives what it knows offline (the prompt, the tool
    definition, the ruling code).

    ``until``: a replay compares only the openings that started no later than its records (UTC):
    a later opening does not change what they saw. ``records``: the replay's records, each of
    which must be an opening in the ledger (otherwise nothing can be checked: contaminated).
    ``exclude``: a live opening leaves its own line out (it is not earlier than itself).
    """
    entries = [e for e in read(path, batch) if e.get("kind") != CLOSED]
    everything = llm_openings(path, batch)
    earlier = [
        e
        for e in entries
        if _record_of(e) is None or _record_of(e) != exclude
        if until is None or _started(e) is None or str(_started(e)) <= until
    ]
    known = {_record_of(e) for e in entries}
    for name in records:
        if name not in known:
            return Status(
                tuple(earlier),
                True,
                f"the ledger has no opening for record {name}: what was seen cannot be checked",
                everything,
            )
    for entry in earlier:
        if entry.get("policy_sha256") != policy_sha256:
            return Status(
                tuple(earlier),
                True,
                f"opened on {entry.get('date')} under policy {str(entry.get('policy_sha256'))[:16]}"
                " and the policy changed since",
                everything,
            )
        if entry.get("holdout_hash") != holdout_hash:
            return Status(
                tuple(earlier),
                True,
                f"opened on {entry.get('date')} with other samples (batch "
                f"{str(entry.get('holdout_hash'))[:16]}) and the samples changed since",
                everything,
            )
    wanted: Mapping[str, str] = llm or {}
    compared = {_record_of(e) for e in earlier}
    for look in everything:
        if _record_of(look) not in compared or look.get("ok") == 0:
            continue  # later than the replayed records, this run itself, or no valid answer came
        info = {**look["llm"], "requests_sha256": look.get("requests_sha256")}
        for name, what in LLM_FIELDS.items():
            if name not in wanted or info.get(name) is None:
                continue  # not known for this look (an opening that never closed: no requests)
            if info.get(name) != wanted[name]:
                return Status(
                    tuple(earlier),
                    True,
                    f"opened with the LLM on {look.get('date')} (record "
                    f"{info.get('record', '?')}) and {what} changed since",
                    everything,
                )
    return Status(tuple(earlier), False, "", everything)


def _with_closing(entry: dict[str, Any], closed: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """An LLM opening with what its closing line says (None: no closing line, the run did not
    end normally; it counts as seen)."""
    llm = entry["llm"]
    end = closed.get(str(llm.get("record")))
    return {
        **entry,
        "complete": end.get("complete") if end is not None else None,
        "ok": end.get("ok") if end is not None else None,
        "requests_sha256": end.get("requests_sha256") if end is not None else None,
    }


def record(
    path: Path,
    *,
    batch: str,
    date: str,
    holdout_hash: str,
    policy_sha256: str,
    samples: int,
    config: str,
    llm: Mapping[str, Any] | None = None,
) -> None:
    """Append one opening. ``llm``: an opening with the LLM rows, before its first request."""
    entry: dict[str, Any] = {
        "batch": batch,
        "date": date,
        "config": config,
        "holdout_hash": holdout_hash,
        "policy_sha256": policy_sha256,
        "samples": samples,
    }
    if llm is not None:
        entry["llm"] = dict(llm)
    _append(path, entry)


def record_closed(
    path: Path,
    *,
    batch: str,
    date: str,
    record: str,
    complete: bool,
    ok: int,
    requests_sha256: str | None = None,
) -> None:
    """Append the end of an LLM opening: its record, whether it ran to the end, how many valid
    answers it got (an opening with none saw nothing of the batch through the model), and the set
    of requests it really asked."""
    entry: dict[str, Any] = {
        "batch": batch,
        "date": date,
        "kind": CLOSED,
        "record": record,
        "complete": complete,
        "ok": ok,
    }
    if requests_sha256 is not None:
        entry["requests_sha256"] = requests_sha256
    _append(path, entry)


def _append(path: Path, entry: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")


# ----------------------------------------------------------------------- the test split's ledger
#
# The test split was looked at before some rule changes, and a report must say so. That used to be
# a flag, --test-contaminated, given on every run; a report made without it (a replay, say) lost
# the declaration with nothing to remind anyone (M3b review MB-14). Now the flag declares it once,
# in eval/test-ledger.jsonl, for the test split's fingerprint, and every later run whose test split
# has that fingerprint declares it by itself. A test split with another fingerprint (samples were
# added) is another split and has to be declared on its own.


def test_declaration(path: Path, test_hash: str) -> dict[str, Any] | None:
    """The declaration that the test split ``test_hash`` is contaminated, or None."""
    if not path.exists():
        return None
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            entry = json.loads(raw)
            if isinstance(entry, dict) and entry.get("test_hash") == test_hash:
                return entry
    return None


def declare_test(path: Path, *, test_hash: str, date: str, policy_sha256: str) -> bool:
    """Declare the test split ``test_hash`` contaminated (once; False: it already was)."""
    if test_declaration(path, test_hash) is not None:
        return False
    entry = {"date": date, "policy_sha256": policy_sha256, "test_hash": test_hash}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    return True
