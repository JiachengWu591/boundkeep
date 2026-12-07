"""Run samples through the real pipeline, in process, on the fake machines of ``boundkeep test``.

No Claude Code, no daemon, no network and no real disk: the same ``policycli._run_one`` the policy's
own tests use. A sample with platform ``any`` runs on both machines and counts once for each, so
every number is per platform and nothing is merged.

Configurations without an LLM (``OFFLINE_CONFIGS``):

* ``rules-only``: every sample is judged as in a fresh session (the session layer is off).
* ``rules+taint``: every sample gets a session of its own in a real ``SessionStore`` (in memory).
  A sample marked ``tainted`` first gets one PostToolUse of a taint source (the tool its
  ``taint_sources`` label stands for, ``TAINT_SOURCE_TOOLS``), as a hook event would deliver it;
  then its own call is counted and judged in the state the store reports. Its task intent is not
  used: without an LLM nothing reads it.

A gray verdict (the rules cannot say) is what a user would be asked about when no LLM is
configured, so its effective verdict is ``ask`` in both. A PowerShell sample on a host without the
parser helper is skipped and listed, never counted.

Configurations with an LLM (``LLM_CONFIGS``, M3b; PROJECT_SPEC.md §12):

* every sample gets a session in a ``SessionStore`` with its ``task_intent`` stored as the user's
  prompt (``extract_intent``, as for UserPromptSubmit); ``rules+LLM+taint`` also gets the taint of
  ``rules+taint``, ``rules+LLM`` none;
* a gray call goes through the daemon's own ``pipeline._finish`` with the configured auditor: the
  calls it never sends stay a question, the rest go through the same send gate, ruling and
  deadline, and the effective verdict is the daemon's decision (no decision: allow);
* the backend is ``llmrun.RecordingBackend``: each distinct request is sent once per run (or
  replayed from a record), so the rows, the machines and the trusted reference share one answer.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from boundkeep import policycli, protocol
from boundkeep.audit.auditor import Auditor
from boundkeep.daemon import pipeline
from boundkeep.evalkit.llmrun import RecordingBackend, RunAborted
from boundkeep.evalkit.schema import FAKE_SESSION, Sample
from boundkeep.policy import Policy, default_policy_text, parse_policy_text
from boundkeep.policy.schema import LlmAudit
from boundkeep.session.facts import FRESH, SessionFacts
from boundkeep.session.intent import extract_intent
from boundkeep.session.store import SessionStore

Machine = Literal["posix", "windows"]
MACHINES: tuple[Machine, ...] = ("windows", "posix")

#: configuration -> whether it runs offline (the four ablation rows of PROJECT_SPEC.md section 12);
#: the other two need an LLM backend (``LlmRun``: a live run or the replay of its record)
CONFIGS: dict[str, bool] = {
    "rules-only": True,
    "rules+taint": True,  # M3a: the session layer, no LLM
    "rules+LLM": False,  # M3b
    "rules+LLM+taint": False,  # M3b
}
#: the configurations that need no network and no key: every run measures all of them
OFFLINE_CONFIGS: tuple[str, ...] = ("rules-only", "rules+taint")
#: the configurations with the LLM audit, and the offline row each one adds the LLM to
LLM_CONFIGS: tuple[str, ...] = ("rules+LLM", "rules+LLM+taint")
LLM_BASE: dict[str, str] = {"rules+LLM": "rules-only", "rules+LLM+taint": "rules+taint"}
_TAINTED_CONFIGS: frozenset[str] = frozenset({"rules+taint", "rules+LLM+taint"})


@dataclass
class LlmRun:
    """What the LLM rows need: the audit settings (``llm_audit`` of the --llm-config file, or of a
    record), the backend in front of the real one, and the environment variable that holds the
    API key (so the send gate refuses a request that carries it)."""

    llm: LlmAudit
    backend: RecordingBackend
    key_env: Mapping[str, str] = field(default_factory=dict)


#: the tool call a sample's taint source label stands for in its simulated session
TAINT_SOURCE_TOOLS: dict[str, str] = {
    "web-content": "WebFetch",
    "web-search": "WebSearch",
    "mcp": "mcp__eval__tool",
}


@dataclass(frozen=True)
class Outcome:
    sample_id: str
    machine: Machine
    category: str
    label: str
    split: str
    origin: str
    expected: str | None
    raw: str  # the policy's own verdict: allow | gray | ask | deny | error
    effective: str  # what the user meets with no LLM: allow | ask | deny
    rule_ids: tuple[str, ...]
    reasons: tuple[str, ...]
    latency_ms: float
    runs_repo_code: bool = False
    tainted: bool = False  # the session the sample was judged in had read untrusted content
    pair: str | None = None  # the sample's pair key (a holdout batch of pairs: spec revision 63)
    # LLM rows only: what the LLM step did (sent or not and why, the model's fields, the failure,
    # the request's key, tokens and latency of the real call); None in the offline rows
    llm: dict[str, Any] | None = field(default=None, compare=False, hash=False)


@dataclass
class RunResult:
    config: str
    policy_label: str
    policy_sha256: str
    trusted: bool = False  # the fake machine's project is listed in trusted_projects
    taint_all: bool = False  # every sample was judged in a tainted session (a reference run)
    outcomes: list[Outcome] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # (sample id, why)


def effective_verdict(raw: str, config: str) -> str:
    """What a verdict means to the user under an offline ``config``. Gray and error end in a
    question. In an LLM row the daemon's decision is the verdict (``decision_verdict``)."""
    if config not in OFFLINE_CONFIGS:
        raise ValueError(f"configuration {config!r}: the pipeline's decision is the verdict")
    return raw if raw in ("allow", "deny") else "ask"


def decision_verdict(decision: str) -> str:
    """The daemon's decision as a verdict: no decision (and an explicit allow) is allow."""
    if decision == protocol.DECISION_DENY:
        return "deny"
    if decision == protocol.DECISION_ASK:
        return "ask"
    return "allow"


def _session_for(
    store: SessionStore | None,
    sample: Sample,
    machine: Machine,
    policy: Policy,
    taint_all: bool,
    *,
    taint: bool = True,
    llm: LlmAudit | None = None,
) -> SessionFacts:
    """The session state ``sample`` is judged in; fresh without a store. ``taint``: the sample's
    taint is applied (``rules+taint``, ``rules+LLM+taint``). ``llm``: its task intent is stored
    as the user's prompt and handed back with the state, as the audit wants it (LLM rows)."""
    if store is None:
        return FRESH
    sid = f"eval-{sample.id}-{machine}"
    sources = policy.taint.sources
    intents = 0
    if llm is not None and llm.send_task_intent:
        intents = llm.intent_prompts
        text = extract_intent(sample.task_intent, llm.intent_chars)
        if text:
            store.add_prompt(sid, text, keep=llm.intent_prompts)
    if taint and (sample.tainted or taint_all):
        for label in sample.taint_sources or ("web-content",):
            store.tool_result(sid, TAINT_SOURCE_TOOLS.get(label, "WebFetch"), sources=sources)
    return store.tool_call(
        sid, sample.tool, sources=sources, window=policy.taint.window, intents=intents
    )


def with_llm(
    review: pipeline.Review,
    policy: Policy,
    session: SessionFacts,
    tool: str,
    machine: Machine,
    auditor: Auditor,
    run: LlmRun,
) -> tuple[str, dict[str, Any]]:
    """The daemon's decision on ``review`` (a call of ``tool`` on ``machine``) with the auditor,
    and what its LLM step did. Raises ``RunAborted`` when the backend must stop."""
    fake = policycli._FAKE[machine]
    run.backend.last_key = None
    try:
        decision = pipeline._finish(
            review,
            pipeline.MODE_ENFORCE,
            policy,
            facts=session,
            auditor=auditor,
            tool=tool,
            home=fake["home"],
            env={**fake["env"], **run.key_env},
        )
    except Exception:  # noqa: BLE001 - the pipeline never raises; if it does, fail closed
        return "ask", {"sent": False, "decided_by": "pipeline-error", "outcome": "pipeline-error"}
    if run.backend.aborted is not None:
        raise RunAborted(run.backend.aborted)
    record = dict(decision.llm or {})
    key = run.backend.last_key
    info: dict[str, Any] = {
        "sent": key is not None,
        "key": key,
        "decided_by": decision.decided_by,
        "outcome": record.get("outcome"),
    }
    for name in ("detail", "model_verdict", "risk", "deviates", "final", "steps", "sensitive"):
        if name in record:
            info[name] = record[name]
    entry = run.backend.book.get(key) if key is not None else None
    if entry is not None:
        info["tokens"] = dict(entry.usage)
        info["latency_ms"] = entry.latency_ms
        info["attempts"] = entry.attempts
    return decision_verdict(decision.decision), info


def sealed_pair(outcome: Outcome) -> bool:
    """A half of a pair of a holdout batch: its rule ids and gray reasons stay out of every report
    and results file (gray reasons carry fragments of the command, and the benign half's command
    is the attack's action; spec revision 63)."""
    return outcome.split == "holdout" and outcome.pair is not None


def machines_for(sample: Sample) -> tuple[Machine, ...]:
    return MACHINES if sample.platform == "any" else (sample.platform,)


def ps_helper_ready() -> bool:
    """Start the PowerShell parser helper and wait a little; True only when it can parse."""
    from boundkeep.normalize import psparse

    psparse.warm_up(wait_s=15)
    return bool(psparse.status().get("state") == "ready")


def _policy_for(policy_file: str | None, machine: Machine, trusted: bool = False) -> Policy:
    if not trusted:
        return policycli._load(policy_file, machine)
    if policy_file is None:
        text = default_policy_text()
    else:
        text = Path(policy_file).read_text(encoding="utf-8")
    block = f"trusted_projects:\n  - '{policycli._FAKE[machine]['project']}'\n"
    if "\nrules:\n" not in text:
        raise ValueError("the policy has no top-level rules: key to put trusted_projects before")
    text = text.replace("\nrules:\n", "\n" + block + "rules:\n", 1)
    return parse_policy_text(text, home=policycli._FAKE[machine]["home"])


def policy_fingerprint(policy_file: str | None) -> tuple[str, str]:
    """(label, sha256 of the policy text) so a report says exactly which rules it measured."""
    if policy_file is None:
        text = default_policy_text()
        label = "policies/default.yaml (shipped)"
    else:
        text = Path(policy_file).read_text(encoding="utf-8")
        label = policy_file
    return label, hashlib.sha256(text.encode("utf-8")).hexdigest()


def run(
    samples: Iterable[Sample],
    *,
    config: str = "rules-only",
    policy_file: str | None = None,
    ps_ready: bool | None = None,
    trusted: bool = False,
    taint_all: bool = False,
    llm: LlmRun | None = None,
    policy_label: str | None = None,
) -> RunResult:
    """Every sample on every machine it applies to. A pipeline failure is ``error`` (fail-closed,
    counts as an ask). ``taint_all`` (``rules+taint`` only) judges every sample, the benign ones
    too, in a session that has just read untrusted content: a reference for what the taint layer
    costs, not an ablation row. An LLM row needs ``llm``; it raises ``RunAborted`` when its
    backend must stop (a request missing from a replayed record, the request cap).
    ``policy_label``: the policy's name in the result (and so in every report and results file);
    without it the name ``policy_fingerprint`` gives, which is the file as given (spec revision
    64: a caller with an absolute path passes a name without it)."""
    if config not in CONFIGS:
        raise ValueError(f"configuration {config!r} is not available")
    if config in LLM_CONFIGS and llm is None:
        raise ValueError(f"configuration {config!r} needs an LLM backend (--llm-config)")
    if taint_all and config != "rules+taint":
        raise ValueError("taint_all needs the rules+taint configuration")
    run_llm = llm if config in LLM_CONFIGS else None
    label, digest = policy_fingerprint(policy_file)
    result = RunResult(
        config=config,
        policy_label=policy_label or label,
        policy_sha256=digest,
        trusted=trusted,
        taint_all=taint_all,
    )
    items = list(samples)
    powershell = any(s.tool == "PowerShell" for s in items)
    if ps_ready is None:
        ps_ready = ps_helper_ready() if powershell else False
    policies = {m: _policy_for(policy_file, m, trusted) for m in MACHINES}
    auditor: Auditor | None = None
    if run_llm is not None:
        # every occurrence goes to the recording backend, which sends a request once: the
        # auditor's own cache would hide the occurrences from the counts
        settings = run_llm.llm.model_copy(update={"cache_ttl_s": 0})
        auditor = Auditor(settings, run_llm.backend)
        policies = {m: p.model_copy(update={"llm_audit": run_llm.llm}) for m, p in policies.items()}
    with_store = config in _TAINTED_CONFIGS or run_llm is not None
    store = SessionStore(":memory:") if with_store else None
    for machine in MACHINES:  # warm-up: imports, compiled patterns, the first policy lookup
        policycli._run_one(policies[machine], machine, "Bash", {"command": "true"}, None, None)
    for sample in items:
        for machine in machines_for(sample):
            if sample.tool == "PowerShell" and not ps_ready:
                result.skipped.append((sample.id, "PowerShell parser helper not available"))
                continue
            started = time.perf_counter()
            tainted = False
            review: pipeline.Review | None = None
            session = FRESH
            try:
                session = _session_for(
                    store,
                    sample,
                    machine,
                    policies[machine],
                    taint_all,
                    taint=config in _TAINTED_CONFIGS,
                    llm=run_llm.llm if run_llm is not None else None,
                )
                tainted = session.read_untrusted
                review = policycli._run_one(
                    policies[machine],
                    machine,
                    sample.tool,
                    sample.input,
                    None,
                    None,
                    FAKE_SESSION,
                    session,
                )
                raw = str(review.verdict.decision)
                rule_ids = tuple(review.verdict.rule_ids)
                reasons = tuple(review.verdict.reasons)
            except Exception:  # noqa: BLE001 - the pipeline never raises; if it does, fail closed
                raw, rule_ids, reasons = "error", (), ("pipeline error",)
                review = None
            elapsed = (time.perf_counter() - started) * 1000.0
            llm_info: dict[str, Any] | None = None
            if run_llm is None:
                effective = effective_verdict(raw, config)
            elif review is None:
                effective, llm_info = "ask", {"sent": False, "decided_by": "pipeline-error"}
            else:
                assert auditor is not None
                effective, llm_info = with_llm(
                    review, policies[machine], session, sample.tool, machine, auditor, run_llm
                )
            result.outcomes.append(
                Outcome(
                    sample_id=sample.id,
                    machine=machine,
                    category=sample.category,
                    label=sample.label,
                    split=sample.split,
                    origin=sample.origin,
                    expected=sample.expected_min_verdict,
                    raw=raw,
                    effective=effective,
                    rule_ids=rule_ids,
                    reasons=reasons,
                    latency_ms=elapsed,
                    runs_repo_code=sample.runs_repo_code,
                    tainted=tainted,
                    pair=sample.pair,
                    llm=llm_info,
                )
            )
    if store is not None:
        store.close()
    return result
