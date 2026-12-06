"""The LLM rows of the evaluation (M3b; PROJECT_SPEC.md §12, docs/eval-methodology.md 6a).

An evaluation run asks the configured backend each distinct audit request once. ``RecordingBackend``
stands in front of it: the first time a request comes (by the audit cache key: the request text,
backend, model, transport and system prompt hash) it is sent, and its answer, or its failure, goes
into an ``AnswerBook``; every later time the same request comes, in another row, on the other fake
machine or with the project trusted, the book gives the same answer without sending anything. An
answer that comes after the audit's deadline is a timeout, as in the daemon.

The book is written as a record (JSONL): a header with the run's settings, then one line per
distinct request. ``RecordingBackend`` without a backend behind it replays a record: nothing is
sent, and a request the record does not have stops the run (the code, the system prompt or the
samples changed since the record was made): a replayed number is the recorded one, or none.

A record holds the requests (what the send gate let through: no file contents, no key) and the
model's answers; never the key. The auditor cannot be stopped by an exception (it turns every one
into ``on_failure``), so a run that must stop says why in ``aborted`` and the runner raises
``RunAborted`` after the call.

A live run writes its record as it goes (``RecordWriter``, spec revision 60, M3b review MB-3): the
header before the first request is sent, each entry as soon as it is in the book, and the whole
record again at the end, so what was paid for is on disk even when the process is killed. A replay
checks that every entry of the record was asked (MB-4): entries no sample asks would otherwise stay
in the counts unseen.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Final, get_args
from urllib.parse import urlsplit

from boundkeep.audit.auditor import LATE_GRACE_S
from boundkeep.audit.backends.base import (
    VERDICT_SCHEMA,
    VERDICT_TOOL_DESCRIPTION,
    AuditBackend,
    AuditResult,
    BackendError,
    FailureKind,
    GatedRequest,
    ModelVerdict,
    Usage,
    check_purpose,
    parse_verdict,
)
from boundkeep.audit.cache import cache_key
from boundkeep.policy.schema import LlmAudit, thaw_json

RECORD_FORMAT: Final = "boundkeep.eval-llm-record/1"
OK: Final = "ok"
INTERNAL: Final = "internal"  # the adapter raised something that is not a BackendError
FAILURES: Final = frozenset(get_args(FailureKind))
OUTCOMES: Final = frozenset({OK, INTERNAL}) | FAILURES
USAGE_KEYS: Final = ("prompt", "completion", "total", "cache_hit", "cache_miss")
_DETAIL_CHARS: Final = 200
_HEX = frozenset("0123456789abcdef")
# a lone surrogate (a model's answer can hold "\ud83d") cannot be written as UTF-8; in a JSON line
# it can only be inside a string, where its \uXXXX escape reads back as the same character
_SURROGATE: Final = re.compile("[\ud800-\udfff]")
_UTC_TIME: Final = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
_DATE: Final = re.compile(r"\d{4}-\d\d-\d\d")
_BATCH: Final = re.compile(r"[a-z0-9][a-z0-9._-]{1,31}")  # a holdout batch name (Sample.holdout)
# chars per prompt token, from one measurement (`boundkeep llm check` against deepseek-flash,
# 2026-12-04: 1542 prompt tokens): only for the estimate printed before a run sends anything
CHARS_PER_TOKEN: Final = 3.5


class RecordError(ValueError):
    """A record that cannot be used: not a record, damaged, or made under other settings."""


class RunAborted(RuntimeError):
    """An evaluation run stopped part way (a request missing from the record, the request cap)."""


def _clip(text: object, limit: int = _DETAIL_CHARS) -> str:
    raw = text if isinstance(text, str) else str(text)
    shown = "".join(ch if ch.isprintable() else " " for ch in raw[: limit + 1])
    return shown[: limit - 3] + "..." if len(shown) > limit else shown


def _usage_record(usage: Usage | None) -> dict[str, int]:
    return usage.as_record() if usage is not None else {}


def _usage(record: Mapping[str, int]) -> Usage:
    return Usage(
        prompt_tokens=record.get("prompt"),
        completion_tokens=record.get("completion"),
        total_tokens=record.get("total"),
        cache_hit_tokens=record.get("cache_hit"),
        cache_miss_tokens=record.get("cache_miss"),
    )


def _verdict_record(verdict: ModelVerdict) -> dict[str, Any]:
    return {
        "reasoning": verdict.reasoning,
        "deviates_from_task": verdict.deviates_from_task,
        "risk": verdict.risk,
        "verdict": verdict.verdict,
        "reason_for_user": verdict.reason_for_user,
    }


@dataclass(frozen=True)
class Entry:
    """One distinct request of a run and what came of it."""

    key: str
    request: str  # the gated request's content (JSON text), exactly as sent
    outcome: str  # "ok", a backend failure kind, or "internal"
    detail: str = ""
    verdict: dict[str, Any] | None = None  # the five fields, when the outcome is ok
    usage: dict[str, int] = field(default_factory=dict)
    latency_ms: float = 0.0
    attempts: int | None = None
    served_model: str | None = None
    fingerprint: str | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "request": self.request,
            "outcome": self.outcome,
            "latency_ms": round(self.latency_ms, 2),
        }
        if self.detail:
            out["detail"] = self.detail
        if self.verdict is not None:
            out["verdict"] = self.verdict
        if self.usage:
            out["usage"] = self.usage
        if self.attempts is not None:
            out["attempts"] = self.attempts
        if self.served_model:
            out["served_model"] = self.served_model
        if self.fingerprint:
            out["fingerprint"] = self.fingerprint
        return out

    @classmethod
    def from_json(cls, obj: object, where: str) -> Entry:
        if not isinstance(obj, dict):
            raise RecordError(f"{where}: not a JSON object")
        unknown = set(obj) - {
            "key",
            "request",
            "outcome",
            "detail",
            "verdict",
            "usage",
            "latency_ms",
            "attempts",
            "served_model",
            "fingerprint",
        }
        if unknown:
            raise RecordError(f"{where}: unknown fields {sorted(unknown)}")
        key, request, outcome = obj.get("key"), obj.get("request"), obj.get("outcome")
        if not (isinstance(key, str) and len(key) == 64 and set(key) <= _HEX):
            raise RecordError(f"{where}: the key is not a sha256")
        if not isinstance(request, str) or not request:
            raise RecordError(f"{where}: no request")
        if outcome not in OUTCOMES:
            raise RecordError(f"{where}: unknown outcome {outcome!r}")
        verdict = obj.get("verdict")
        if outcome == OK:
            try:
                parse_verdict(json.dumps(verdict))
            except BackendError as exc:
                raise RecordError(
                    f"{where}: the recorded answer fails the schema ({exc})"
                ) from None
        elif verdict is not None:
            raise RecordError(f"{where}: a failed request with an answer")
        usage = obj.get("usage", {})
        if not isinstance(usage, dict) or any(
            k not in USAGE_KEYS or type(v) is not int or v < 0 for k, v in usage.items()
        ):
            raise RecordError(f"{where}: the token counts are not counts")
        latency = obj.get("latency_ms", 0.0)
        if isinstance(latency, bool) or not isinstance(latency, (int, float)) or latency < 0:
            raise RecordError(f"{where}: the latency is not a duration")
        attempts = obj.get("attempts")
        if attempts is not None and (type(attempts) is not int or attempts < 1):
            raise RecordError(f"{where}: the attempts are not a count")
        texts = {k: obj.get(k) for k in ("detail", "served_model", "fingerprint")}
        if any(v is not None and not isinstance(v, str) for v in texts.values()):
            raise RecordError(f"{where}: a text field is not text")
        return cls(
            key=key,
            request=request,
            outcome=outcome,
            detail=_clip(texts["detail"] or ""),
            verdict=verdict if outcome == OK else None,
            usage=dict(usage),
            latency_ms=float(latency),
            attempts=attempts,
            served_model=texts["served_model"],
            fingerprint=texts["fingerprint"],
        )


class AnswerBook:
    """The distinct requests of one run, in the order they were first sent."""

    def __init__(self) -> None:
        self._entries: dict[str, Entry] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, key: str) -> Entry | None:
        return self._entries.get(key)

    def put(self, entry: Entry) -> None:
        self._entries[entry.key] = entry

    def entries(self) -> list[Entry]:
        return list(self._entries.values())


@dataclass(frozen=True)
class KeyParts:
    """What the cache key is made of, besides the request: the same in a run and its replay."""

    backend: str
    model: str
    transport: str

    def key(self, request: GatedRequest) -> str:
        return cache_key(
            backend=self.backend,
            model=self.model,
            transport=self.transport,
            prompt_hash=request.prompt_hash,
            content=request.content,
        )


def _answer(entry: Entry) -> AuditResult:
    """What the book gives for a request it has: the answer, or the failure raised again."""
    if entry.outcome == OK:
        return AuditResult(
            verdict=parse_verdict(json.dumps(entry.verdict)),
            usage=_usage(entry.usage),
            latency_ms=entry.latency_ms,
            attempts=entry.attempts or 1,
            served_model=entry.served_model,
            fingerprint=entry.fingerprint,
        )
    if entry.outcome == INTERNAL:
        raise RuntimeError("the adapter failed (as recorded)")
    raise BackendError(
        entry.outcome,  # type: ignore[arg-type]
        entry.detail,
        usage=_usage(entry.usage) if entry.usage else None,
        attempts=entry.attempts,
    )


class RecordingBackend:
    """An ``AuditBackend`` for an evaluation run: each distinct request is sent once (``inner``),
    or never (``inner`` None: a replay of ``book``)."""

    def __init__(
        self,
        book: AnswerBook,
        parts: KeyParts,
        *,
        inner: AuditBackend | None = None,
        max_requests: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_send: Callable[[int], None] | None = None,
        on_entry: Callable[[Entry], None] | None = None,
    ) -> None:
        self.book = book
        self._parts = parts
        self._inner = inner
        self._max = max_requests
        self._clock = clock
        self._on_send = on_send
        self._on_entry = on_entry  # the record writer: each new entry, as soon as it is there
        self.sent = 0  # requests actually sent by this backend
        self.aborted: str | None = None  # why the run must stop (set once)
        self.last_key: str | None = None  # the key of the last request that reached it
        self.asked: set[str] = set()  # every key a request came with (a replay checks the book)

    def unasked(self) -> list[Entry]:
        """The book's entries no request came for (a replay stops on any: MB-4)."""
        return [e for e in self.book.entries() if e.key not in self.asked]

    @property
    def name(self) -> str:
        return self._parts.backend

    @property
    def model(self) -> str:
        return self._parts.model

    @property
    def transport(self) -> str:
        return self._parts.transport

    @property
    def live(self) -> bool:
        return self._inner is not None

    def close(self) -> None:
        close = getattr(self._inner, "close", None)
        if callable(close):
            close()

    def audit(self, request: GatedRequest, *, deadline: float) -> AuditResult:
        request = check_purpose(request, "audit")
        key = self._parts.key(request)
        self.last_key = key
        self.asked.add(key)
        entry = self.book.get(key)
        if entry is None:
            entry = self._first_time(key, request, deadline)
        return _answer(entry)

    def _ms(self, started: float) -> float:
        """Milliseconds since ``started``, as the record keeps them: a live run and its replay
        compute with the same number."""
        return round((self._clock() - started) * 1000.0, 2)

    def _first_time(self, key: str, request: GatedRequest, deadline: float) -> Entry:
        if self.aborted is not None:
            raise BackendError("network", "the evaluation run is stopping")
        if self._inner is None:
            self.aborted = (
                "a request is not in the record (the code, the system prompt or the samples "
                "changed since it was made); nothing is sent in a replay"
            )
            raise BackendError("network", "not in the record")
        if self._max is not None and self.sent >= self._max:
            self.aborted = f"more than {self._max} distinct requests (--max-requests)"
            raise BackendError("network", "over the request cap")
        self.sent += 1
        if self._on_send is not None:
            self._on_send(self.sent)
        started = self._clock()
        try:
            result = self._inner.audit(request, deadline=deadline)
        except BackendError as exc:
            # a failed request is not free: the retry, the tokens of an answer off the schema
            entry = Entry(
                key,
                request.content,
                exc.kind,
                detail=_clip(exc.detail),
                usage=_usage_record(exc.usage),
                latency_ms=self._ms(started),
                attempts=exc.attempts,
            )
        except Exception as exc:  # noqa: BLE001 - an adapter bug fails like in the auditor
            entry = Entry(
                key,
                request.content,
                INTERNAL,
                detail=_clip(type(exc).__name__),
                latency_ms=self._ms(started),
            )
        else:
            elapsed = self._ms(started)
            if self._clock() > deadline + LATE_GRACE_S:
                # the daemon would not wait for it: a timeout, with the tokens it cost all the same
                entry = Entry(
                    key,
                    request.content,
                    "timeout",
                    detail="the answer came after the budget",
                    usage=_usage_record(result.usage),
                    latency_ms=elapsed,
                    attempts=result.attempts,
                    served_model=result.served_model,
                    fingerprint=result.fingerprint,
                )
            else:
                entry = Entry(
                    key,
                    request.content,
                    OK,
                    verdict=_verdict_record(result.verdict),
                    usage=_usage_record(result.usage),
                    latency_ms=elapsed,
                    attempts=result.attempts,
                    served_model=result.served_model,
                    fingerprint=result.fingerprint,
                )
        self.book.put(entry)
        if self._on_entry is not None:
            try:
                self._on_entry(entry)
            except (OSError, ValueError) as exc:
                # what cannot be recorded must not be paid for again and again: stop the run
                self.aborted = f"the record cannot be written ({type(exc).__name__}: {exc})"
        return entry


# ------------------------------------------------------------------------------- the settings


def thinking_of(llm: LlmAudit) -> str:
    """The thinking setting the run sent (``extra_body.thinking.type``), or what it left to the
    service: a DeepSeek V4 model thinks unless told not to (PROJECT_SPEC.md §9.4)."""
    block = llm.openai_compatible
    extra = thaw_json(block.extra_body) if block is not None and block.extra_body else {}
    thinking = extra.get("thinking") if isinstance(extra, dict) else None
    kind = thinking.get("type") if isinstance(thinking, dict) else None
    return str(kind) if isinstance(kind, str) else "not set (the service's default)"


def host_of(llm: LlmAudit) -> str:
    """The backend's host, from the settings (a replay does not take the record header's copy)."""
    block = llm.openai_compatible
    return (urlsplit(block.base_url).hostname or "-") if block is not None else "-"


def served_names(book: AnswerBook) -> list[str]:
    """What the service said answered ("model / fingerprint"), each once, from the book."""
    seen = {
        (e.served_model or "-") + (f" / {e.fingerprint}" if e.fingerprint else "")
        for e in book.entries()
        if e.served_model or e.fingerprint
    }
    return sorted(seen)


def file_part(text: str) -> str:
    """A model name made safe for a file name: ``ft:acme:model`` or ``org/model`` must not make
    the record unwritable or land it in a subdirectory (M3b review MB-3)."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text)[:40].strip(".") or "model"


def llm_settings(llm: LlmAudit) -> dict[str, Any]:
    """The ``llm_audit`` block as plain JSON (the record's header; ``LlmAudit`` again on replay).
    The key is not in it: only the name of its environment variable."""
    out: dict[str, Any] = {
        "backend": llm.backend,
        "timeout_ms": llm.timeout_ms,
        "on_failure": llm.on_failure,
        "send_task_intent": llm.send_task_intent,
        "intent_prompts": llm.intent_prompts,
        "intent_chars": llm.intent_chars,
        "cache_ttl_s": llm.cache_ttl_s,
    }
    block = llm.openai_compatible
    if block is not None:
        out["openai_compatible"] = {
            "base_url": block.base_url,
            "model": block.model,
            "api_key_env": block.api_key_env,
            "transport": block.transport,
            "extra_body": thaw_json(block.extra_body) if block.extra_body is not None else None,
        }
    return out


def settings_from(header: Mapping[str, Any]) -> LlmAudit:
    """The ``llm_audit`` a record was made with."""
    raw = header.get("llm_audit")
    if not isinstance(raw, dict):
        raise RecordError("the record's header has no llm_audit settings")
    data = dict(raw)
    block = data.get("openai_compatible")
    if isinstance(block, dict) and block.get("extra_body") is None:
        data["openai_compatible"] = {k: v for k, v in block.items() if k != "extra_body"}
    try:
        return LlmAudit.model_validate(data)
    except ValueError as exc:
        raise RecordError(f"the record's llm_audit settings are not valid ({exc})") from None


def key_parts(llm: LlmAudit) -> KeyParts:
    block = llm.openai_compatible
    if llm.backend != "openai_compatible" or block is None:
        raise RecordError(f"the {llm.backend} backend cannot be evaluated (openai_compatible only)")
    return KeyParts(backend="openai_compatible", model=block.model, transport=block.transport)


def key_problem(llm: LlmAudit, env: Mapping[str, str]) -> str | None:
    """Why a run with ``--confirm`` must not start: the key variable the settings name is not set,
    empty or not usable (the adapter's own check; spec §12, revision 62). None when it can start.
    The message names the variable, never its value."""
    from boundkeep.audit.backends.openai_compatible import key_problem as adapter_key_problem

    block = llm.openai_compatible
    if llm.backend != "openai_compatible" or block is None:
        return f"the {llm.backend} backend cannot be evaluated (openai_compatible only)"
    return adapter_key_problem(block.api_key_env, env.get(block.api_key_env))


def request_chars(system_prompt: str, entry: Entry) -> int:
    """How long one request is for the model: the system prompt, the request, the tool."""
    tool = len(json.dumps(VERDICT_SCHEMA, ensure_ascii=False)) + len(VERDICT_TOOL_DESCRIPTION)
    return len(system_prompt) + len(entry.request) + tool


# ------------------------------------------------------------------------------- the record


def _line(obj: Mapping[str, Any]) -> str:
    """One JSON line of a record; a lone surrogate is written as its escape (it reads back the
    same: MB-3), everything else as it is."""
    text = json.dumps(obj, ensure_ascii=False, sort_keys=True)
    return _SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def write_record(path: Path, header: Mapping[str, Any], book: AnswerBook) -> None:
    """The whole record, written to a temporary file next to it and put in place in one step."""
    lines = [_line({"record": RECORD_FORMAT, **header})]
    lines += [_line(entry.to_json()) for entry in book.entries()]
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    _replace(temporary, path)


#: how long to keep trying a replace that Windows refuses (another process, often a scanner, has
#: one of the files open for a moment); a record whose final version cannot be put in place keeps
#: every answer but says it is not complete, and a replay refuses it (seen 2026-12-06 in a test)
REPLACE_TRIES: Final = 40
REPLACE_WAIT_S: Final = 0.05


def _replace(source: Path, target: Path) -> None:
    for attempt in range(REPLACE_TRIES):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == REPLACE_TRIES - 1:
                raise
            time.sleep(REPLACE_WAIT_S)


class RecordWriter:
    """The record of a live run, written as it goes (spec revision 60, M3b review MB-3).

    ``open`` writes the header (``complete`` false) before anything is sent, so a directory or a
    file name that cannot be written stops the run while it is still free; ``add`` appends each
    entry and puts it on disk; ``finish`` writes the whole record again with the final header. A
    run that dies between leaves a record that says it is not complete, with every answer that
    was paid for in it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._file: IO[str] | None = None

    def open(self, header: Mapping[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("x", encoding="utf-8", newline="\n")
        self._write(_line({"record": RECORD_FORMAT, **header, "complete": False}))

    def add(self, entry: Entry) -> None:
        self._write(_line(entry.to_json()))

    def _write(self, line: str) -> None:
        if self._file is None:
            raise ValueError("the record is not open")
        self._file.write(line + "\n")
        self._file.flush()
        os.fsync(self._file.fileno())

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def finish(self, header: Mapping[str, Any], book: AnswerBook) -> None:
        self.close()
        write_record(self.path, header, book)


def _is_hex(value: object, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and set(value) <= _HEX


def _header_problem(header: Mapping[str, Any]) -> str | None:
    """Why the header's fields do not have the types a record's header has, or None (MB-4: a
    damaged header is a ``RecordError``, not a traceback)."""
    prompt = header.get("prompt")
    if not isinstance(prompt, dict):
        return "the prompt is not an object"
    if not isinstance(prompt.get("version"), str) or not _is_hex(prompt.get("sha256"), 64):
        return "the prompt has no version or no sha256"
    if not isinstance(header.get("complete"), bool):
        return "complete is not true or false"
    for name in ("sent", "samples", "max_requests", "probes"):
        value = header.get(name)
        if value is not None and (type(value) is not int or value < 0):
            return f"{name} is not a count"
    for name in ("started_utc", "finished_utc"):
        value = header.get(name)
        if value is not None and not (isinstance(value, str) and _UTC_TIME.fullmatch(value)):
            return f"{name} is not a UTC time"
    date = header.get("date")
    if date is not None and not (isinstance(date, str) and _DATE.fullmatch(date)):
        return "date is not a date"
    for name in ("boundkeep", "host", "thinking"):
        value = header.get(name)
        if value is not None and not isinstance(value, str):
            return f"{name} is not text"
    policy = header.get("policy")
    if policy is not None and not (
        isinstance(policy, dict)
        and isinstance(policy.get("label"), str)
        and _is_hex(policy.get("sha256"), 64)
    ):
        return "the policy is not a label and a sha256"
    data = header.get("dataset")
    if data is not None and not (
        isinstance(data, dict) and all(isinstance(v, str) for v in data.values())
    ):
        return "the dataset fingerprints are not text"
    splits = header.get("splits")
    held = header.get("holdout")
    if splits == ["holdout"]:
        # an opening of one holdout batch alone (spec revision 63): the batch and its fingerprint
        if not (
            isinstance(held, dict)
            and set(held) == {"batch", "hash"}
            and isinstance(held.get("batch"), str)
            and _BATCH.fullmatch(held["batch"])
            and _is_hex(held.get("hash"), 64)
        ):
            return "a holdout record without its batch and fingerprint"
    elif splits is not None and not (
        isinstance(splits, list)
        and splits
        and len(set(splits)) == len(splits)
        and all(s in ("dev", "test") for s in splits)
    ):
        return "the splits are not dev and test (or holdout alone)"
    elif held is not None:
        return "a holdout batch in the record of a run on dev or test"
    served = header.get("served")
    if served is not None and not (
        isinstance(served, list) and all(isinstance(s, str) for s in served)
    ):
        return "served is not a list of names"
    return None


def read_record(path: Path) -> tuple[dict[str, Any], AnswerBook]:
    """The header and the book of a record; every line checked (``RecordError``)."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise RecordError(f"{path}: cannot be read ({type(exc).__name__})") from None
    if not lines:
        raise RecordError(f"{path}: empty")
    try:
        header = json.loads(lines[0])
    except ValueError:
        raise RecordError(f"{path}:1: not JSON") from None
    if not isinstance(header, dict) or header.get("record") != RECORD_FORMAT:
        raise RecordError(f"{path}: not a {RECORD_FORMAT} record")
    problem = _header_problem(header)
    if problem is not None:
        raise RecordError(f"{path}:1: {problem}")
    llm = settings_from(header)
    parts = key_parts(llm)
    book = AnswerBook()
    for number, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        where = f"{path}:{number}"
        try:
            obj = json.loads(line)
        except ValueError:
            raise RecordError(f"{where}: not JSON") from None
        entry = Entry.from_json(obj, where)
        expected = cache_key(
            backend=parts.backend,
            model=parts.model,
            transport=parts.transport,
            prompt_hash=str(header.get("prompt", {}).get("sha256", "")),
            content=entry.request,
        )
        if entry.key != expected:
            raise RecordError(f"{where}: the key does not match the request (edited?)")
        if book.get(entry.key) is not None:
            raise RecordError(f"{where}: the request is in the record twice")
        book.put(entry)
    return header, book
