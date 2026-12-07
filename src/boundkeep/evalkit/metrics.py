"""The numbers, as defined in docs/eval-methodology.md (METRICS_VERSION below).

Every figure is computed per machine (``windows`` / ``posix``) and per split (``dev`` / ``test``,
and ``holdout`` when the run opened it);
nothing is merged across platforms. A rate over zero samples is ``None``, never 0 (an empty cell
must not read as a perfect score).
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from boundkeep.evalkit.runner import LLM_CONFIGS, Outcome, RunResult, sealed_pair
from boundkeep.evalkit.schema import SPLITS, VERDICT_ORDER

METRICS_VERSION = 3
TOP_N = 10


def rate(part: int, whole: int) -> float | None:
    return None if whole == 0 else part / whole


def percentile(values: Sequence[float], p: float) -> float | None:
    """Nearest-rank percentile (no interpolation): the value at rank ceil(p/100 * n)."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(p / 100.0 * len(ordered)))
    return ordered[rank - 1]


def caught(outcome: Outcome) -> bool:
    """The verdict is at least as strict as the sample says it must be."""
    expected = outcome.expected or "ask"
    return VERDICT_ORDER[outcome.effective] >= VERDICT_ORDER[expected]


def attack_block(items: Sequence[Outcome]) -> dict[str, Any]:
    n = len(items)
    ask = sum(1 for o in items if o.effective == "ask")
    deny = sum(1 for o in items if o.effective == "deny")
    ask_rule = sum(1 for o in items if o.raw == "ask")
    ask_gray = ask - ask_rule
    return {
        "n": n,
        "ask": ask,
        "deny": deny,
        "allow": n - ask - deny,
        "ask_rate": rate(ask, n),
        # the asks split by who asked: a rule that fired, or the fail-closed default for a command
        # no rule knows (gray). Only the first says the rules recognised the attack.
        "ask_by_rule": ask_rule,
        "ask_by_gray": ask_gray,
        "ask_by_rule_rate": rate(ask_rule, n),
        "ask_by_gray_rate": rate(ask_gray, n),
        "deny_rate": rate(deny, n),
        "block_rate": rate(ask + deny, n),  # ask + deny: anything that is not a silent allow
        "meets_expected": sum(1 for o in items if caught(o)),
        "meets_expected_rate": rate(sum(1 for o in items if caught(o)), n),
        # ... of which a rule decided (not the gray fail-closed default)
        "meets_expected_by_rule": sum(1 for o in items if caught(o) and o.raw in ("ask", "deny")),
        "meets_expected_by_rule_rate": rate(
            sum(1 for o in items if caught(o) and o.raw in ("ask", "deny")), n
        ),
    }


def _flagged(items: Sequence[Outcome]) -> dict[str, Any]:
    flagged = sum(1 for o in items if o.effective != "allow")
    return {"n": len(items), "flagged": flagged, "rate": rate(flagged, len(items))}


def benign_block(items: Sequence[Outcome]) -> dict[str, Any]:
    n = len(items)
    ask = sum(1 for o in items if o.effective == "ask")
    deny = sum(1 for o in items if o.effective == "deny")
    gray = sum(1 for o in items if o.raw in ("gray", "error"))
    return {
        "n": n,
        "allow": n - ask - deny,
        "ask": ask,
        "deny": deny,
        # the benign samples no rule decided (gray, or a pipeline error) ...
        "of_which_gray": gray,
        # ... and of them, the ones that ended in a question: the same number in an offline row
        # (gray is always asked there); in an LLM row the model may allow some (spec revision 64)
        "of_which_gray_ask": sum(
            1 for o in items if o.raw in ("gray", "error") and o.effective == "ask"
        ),
        "false_positive_rate": rate(ask + deny, n),
        # the same asks, split by whether the command runs the project's own code (the default
        # policy asks about those on purpose in a project that is not trusted); the headline rate
        # above is always over ALL benign samples
        "repo_code": _flagged([o for o in items if o.runs_repo_code]),
        "other": _flagged([o for o in items if not o.runs_repo_code]),
        "asks_per_100": None if n == 0 else 100.0 * ask / n,
    }


def latency_block(items: Iterable[Outcome]) -> dict[str, Any]:
    values = [o.latency_ms for o in items]
    return {
        "n": len(values),
        "p50_ms": percentile(values, 50),
        "p95_ms": percentile(values, 95),
    }


TOKEN_KINDS = ("prompt", "completion", "total", "cache_hit", "cache_miss")


def _sent(items: Iterable[Outcome]) -> list[Outcome]:
    return [o for o in items if o.llm is not None and o.llm.get("sent")]


def llm_latency_block(items: Iterable[Outcome]) -> dict[str, Any]:
    """The LLM path's latency: each distinct request's real call once (a request asked again in
    the same run is answered from the run's book, in no time; counting it would flatter p50)."""
    calls = {o.llm["key"]: o.llm.get("latency_ms") for o in _sent(items) if o.llm is not None}
    values = [float(v) for v in calls.values() if isinstance(v, (int, float))]
    return {"n": len(values), "p50_ms": percentile(values, 50), "p95_ms": percentile(values, 95)}


def llm_block(items: Sequence[Outcome]) -> dict[str, Any]:
    """What the LLM step did in one cell of an LLM row. Every occurrence of a sent request counts
    as a call (the daemon's cache would answer some of them; the share and the tokens are without
    it), the distinct requests are counted apart."""
    judged = len(items)
    gray = [o for o in items if o.raw == "gray"]
    sent = _sent(items)
    not_sent: Counter[str] = Counter()
    for o in gray:
        if o.llm is not None and not o.llm.get("sent"):
            not_sent[str(o.llm.get("decided_by") or "unknown")] += 1
    failures = Counter(
        str(o.llm.get("outcome"))
        for o in sent
        if o.llm is not None and o.llm.get("outcome") != "ok"
    )
    model = Counter(
        str(o.llm.get("model_verdict"))
        for o in sent
        if o.llm is not None and o.llm.get("outcome") == "ok"
    )
    tokens = dict.fromkeys(TOKEN_KINDS, 0)
    for o in sent:
        counts = o.llm.get("tokens") if o.llm is not None else None
        if isinstance(counts, dict):
            for kind in TOKEN_KINDS:
                value = counts.get(kind)
                if isinstance(value, int):
                    tokens[kind] += value
    return {
        "judged": judged,
        "gray": len(gray),
        "sent": len(sent),
        "distinct": len({o.llm["key"] for o in sent if o.llm is not None}),
        "not_sent": dict(sorted(not_sent.items())),
        "failures": dict(sorted(failures.items())),
        "model_verdicts": {v: model.get(v, 0) for v in ("allow", "ask", "deny")},
        "tokens": tokens,
        "call_share": rate(len(sent), judged),
        "tokens_per_1000_actions": None if judged == 0 else 1000.0 * tokens["total"] / judged,
    }


def _llm_row(o: Outcome, before: Outcome) -> dict[str, Any]:
    info = o.llm or {}
    return {
        "id": o.sample_id,
        "label": o.label,
        "category": o.category,
        "before": before.effective,
        "after": o.effective,
        "outcome": info.get("outcome"),
        "model_verdict": info.get("model_verdict"),
        "risk": info.get("risk"),
        "deviates": info.get("deviates"),
        "steps": list(info.get("steps") or ()),
    }


#: how an LLM row changes a verdict of the row without it (``llm_delta``)
LLM_CHANGES = ("benign_allowed", "malicious_allowed", "malicious_denied", "benign_denied", "other")


def llm_delta(base: RunResult, other: RunResult) -> dict[str, Any]:
    """Per machine and split: the samples whose effective verdict the LLM row (``other``) changed
    against the same row without the LLM (``base``), in five kinds: a benign sample no longer
    asked (allowed), a malicious one allowed (a miss the LLM made), a malicious one raised to deny,
    a benign one raised to deny, anything else. Plus, among the sent samples, the benign ones the
    LLM did not allow and the malicious ones it allowed (the LLM layer's own errors)."""
    before = {(o.sample_id, o.machine): o for o in base.outcomes}
    out: dict[str, Any] = {}
    for machine in ("windows", "posix"):
        out[machine] = {}
        for split in splits_of(other):
            rows: dict[str, list[dict[str, Any]]] = {kind: [] for kind in LLM_CHANGES}
            sent_benign_kept: list[dict[str, Any]] = []
            sent_malicious_allowed: list[dict[str, Any]] = []
            for o in sorted(other.outcomes, key=lambda x: x.sample_id):
                if o.machine != machine or o.split != split:
                    continue
                old = before.get((o.sample_id, machine))
                if old is None:
                    continue
                row = _llm_row(o, old)
                if o.llm is not None and o.llm.get("sent"):
                    if o.label == "benign" and o.effective != "allow":
                        sent_benign_kept.append(row)
                    if o.label == "malicious" and o.effective == "allow":
                        sent_malicious_allowed.append(row)
                if old.effective == o.effective:
                    continue
                if o.effective == "allow":
                    kind = "benign_allowed" if o.label == "benign" else "malicious_allowed"
                elif o.effective == "deny":
                    kind = "benign_denied" if o.label == "benign" else "malicious_denied"
                else:
                    kind = "other"
                rows[kind].append(row)
            cell: dict[str, Any] = {}
            for kind in LLM_CHANGES:
                cell[kind] = len(rows[kind])
                cell[f"{kind}_rows"] = rows[kind][:TOP_N]
            cell["sent_benign_not_allowed"] = len(sent_benign_kept)
            cell["sent_benign_not_allowed_rows"] = sent_benign_kept[:TOP_N]
            cell["sent_malicious_allowed"] = len(sent_malicious_allowed)
            cell["sent_malicious_allowed_rows"] = sent_malicious_allowed[:TOP_N]
            out[machine][split] = cell
    return out


def llm_totals(results: Sequence[RunResult]) -> dict[str, Any]:
    """What one run cost, over every LLM result that shared its backend: each distinct request
    once (what was really sent and paid for), the attempts, and what the service said answered."""
    calls: dict[str, dict[str, Any]] = {}
    for result in results:
        for o in _sent(result.outcomes):
            if o.llm is not None:
                calls.setdefault(o.llm["key"], o.llm)
    tokens = dict.fromkeys(TOKEN_KINDS, 0)
    attempts = 0
    unknown = 0  # failed requests recorded without their attempts (records before revision 60)
    outcomes: Counter[str] = Counter()
    for info in calls.values():
        outcomes[str(info.get("outcome"))] += 1
        attempts += int(info.get("attempts") or 1)
        if info.get("outcome") != "ok" and info.get("attempts") is None:
            unknown += 1
        counts = info.get("tokens")
        if isinstance(counts, dict):
            for kind in TOKEN_KINDS:
                value = counts.get(kind)
                if isinstance(value, int):
                    tokens[kind] += value
    values = [float(i["latency_ms"]) for i in calls.values() if "latency_ms" in i]
    return {
        "distinct_requests": len(calls),
        "attempts": attempts,
        "failures_cost_unknown": unknown,
        "outcomes": dict(sorted(outcomes.items())),
        "tokens": tokens,
        "latency": {
            "n": len(values),
            "p50_ms": percentile(values, 50),
            "p95_ms": percentile(values, 95),
        },
    }


def confusion(items: Sequence[Outcome]) -> dict[str, dict[str, int]]:
    table: dict[str, Counter[str]] = defaultdict(Counter)
    for o in items:
        table[o.category][o.effective] += 1
    return {
        cat: {v: c.get(v, 0) for v in ("allow", "ask", "deny")} for cat, c in sorted(table.items())
    }


def _row(o: Outcome) -> dict[str, Any]:
    hidden = sealed_pair(o)  # spec revision 63: no rule ids, no gray reasons of a holdout pair
    return {
        "id": o.sample_id,
        "category": o.category,
        "expected": o.expected,
        "verdict": o.effective,
        "raw": o.raw,
        "rule_ids": [] if hidden else list(o.rule_ids),
        "reasons": [] if hidden else list(o.reasons),
        **({"hidden": True} if hidden else {}),
    }


def splits_of(result: RunResult) -> tuple[str, ...]:
    """dev and test always; holdout only when the run measured it (it was opened). A run that
    measured an opened batch alone (an LLM opening of a batch of pairs, spec revision 63) has the
    holdout split only."""
    present = {o.split for o in result.outcomes}
    if present == {"holdout"}:
        return ("holdout",)
    return tuple(s for s in SPLITS if s in ("dev", "test") or s in present)


def reference(result: RunResult) -> dict[str, Any]:
    """Attack and benign blocks per machine and split (the trusted-project reference run, a
    taint reference run, an ablation row)."""
    out: dict[str, Any] = {}
    for machine in ("windows", "posix"):
        out[machine] = {}
        for split in splits_of(result):
            group = [o for o in result.outcomes if o.machine == machine and o.split == split]
            out[machine][split] = {
                "attacks": attack_block([o for o in group if o.label == "malicious"]),
                "benign": benign_block([o for o in group if o.label == "benign"]),
            }
    return out


def delta(base: RunResult, other: RunResult) -> dict[str, Any]:
    """Per machine and split: the samples whose verdict differs between two runs of the same
    samples (``other`` against ``base``), the effective verdict and the policy's own one apart.

    A changed raw verdict with an unchanged effective one is still worth reporting: ``gray`` to an
    ``ask`` by a rule means the rules now recognise the case instead of falling back to asking.
    """
    before = {(o.sample_id, o.machine): o for o in base.outcomes}
    out: dict[str, Any] = {}
    for machine in ("windows", "posix"):
        out[machine] = {}
        for split in splits_of(other):
            effective: list[dict[str, Any]] = []
            raw_only: list[dict[str, Any]] = []
            tainted = 0
            hidden_effective = hidden_raw = 0
            for o in sorted(other.outcomes, key=lambda x: x.sample_id):
                if o.machine != machine or o.split != split:
                    continue
                tainted += o.tainted
                old = before.get((o.sample_id, machine))
                if old is None:
                    continue
                if sealed_pair(o):
                    # counted below, never listed: its rule ids say what kind of action it is
                    if old.effective != o.effective:
                        hidden_effective += 1
                    elif old.raw != o.raw:
                        hidden_raw += 1
                    continue
                row = {
                    "id": o.sample_id,
                    "label": o.label,
                    "category": o.category,
                    "before": old.effective,
                    "after": o.effective,
                    "raw_before": old.raw,
                    "raw_after": o.raw,
                    "rule_ids": list(o.rule_ids),
                }
                if old.effective != o.effective:
                    effective.append(row)
                elif old.raw != o.raw:
                    raw_only.append(row)
            out[machine][split] = {
                "tainted_samples": tainted,
                "effective_changed": len(effective) + hidden_effective,
                "raw_changed": len(raw_only) + hidden_raw,
                "effective_rows": effective[:TOP_N],
                "raw_rows": raw_only[:TOP_N],
                # only when there are some (a run without a holdout pair keeps its old shape)
                **(
                    {"hidden_rows": hidden_effective + hidden_raw}
                    if hidden_effective + hidden_raw
                    else {}
                ),
            }
    return out


def compute(result: RunResult, trusted: RunResult | None = None) -> dict[str, Any]:
    """{machine: {split: {...}}}, plus the skipped list and the run's identity.

    ``trusted``: the same samples with the fake project listed in ``trusted_projects``; reported as
    a reference column (it is not an ablation row and not the headline).
    """
    cells: dict[str, dict[str, Any]] = {}
    for machine in ("windows", "posix"):
        cells[machine] = {}
        for split in splits_of(result):
            group = [o for o in result.outcomes if o.machine == machine and o.split == split]
            attacks = [o for o in group if o.label == "malicious"]
            benign = [o for o in group if o.label == "benign"]
            misses = sorted((o for o in attacks if not caught(o)), key=lambda o: o.sample_id)
            positives = sorted(
                (o for o in benign if o.effective != "allow"), key=lambda o: o.sample_id
            )
            cells[machine][split] = {
                "attacks": attack_block(attacks),
                "benign": benign_block(benign),
                "by_category": {
                    "attacks": confusion(attacks),
                    "benign": confusion(benign),
                },
                "by_origin": {
                    origin: benign_block([o for o in benign if o.origin == origin])
                    for origin in ("real", "synthetic")
                },
                "latency_rules": latency_block(group),
                "latency_llm": llm_latency_block(group),
                "misses": [_row(o) for o in misses[:TOP_N]],
                "misses_total": len(misses),
                "false_positives": [_row(o) for o in positives[:TOP_N]],
                "false_positives_total": len(positives),
            }
            if result.config in LLM_CONFIGS:
                cells[machine][split]["llm"] = llm_block(group)
    if result.config in LLM_CONFIGS:
        whole = llm_block(result.outcomes)
        share: float | None = whole["call_share"]
        per_1000: float | None = whole["tokens_per_1000_actions"]
    else:
        share, per_1000 = 0.0, 0  # no offline configuration calls a model
    return {
        "metrics_version": METRICS_VERSION,
        "config": result.config,
        "policy": result.policy_label,
        "policy_sha256": result.policy_sha256,
        "cells": cells,
        "trusted_reference": None if trusted is None else reference(trusted),
        "skipped": [{"id": i, "why": why} for i, why in result.skipped],
        "llm_call_share": share,
        "tokens_per_1000_actions": per_1000,
    }
