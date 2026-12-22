"""The audit log as the viewer sees it: read, follow, filter, page, group by session, count.

Spec §11 "Web 日志查看器" (revision 65). Read-only: the files are opened for reading and nothing
is ever written to them. Standard library plus :mod:`boundkeep.redact` and
:func:`boundkeep.logstore.open_for_reading`.

* **What is kept in memory** is one small :class:`Entry` per record (the fields the filters and
  the counts need, and where the line is on disk); the rest of a record is read back from the file
  by its offset when a page, a detail or a search needs it. Default rotation (5 MiB, five
  backups) bounds the log at about 30 MiB; a bigger log costs memory in proportion to its records.
* **Following**: ``refresh`` looks at ``audit.jsonl`` and ``audit.jsonl.1`` to ``.N``, matches
  files by identity (device and inode, which Windows also reports for NTFS files), reads only what
  was appended since the last look (whole lines only: a half-written last line waits for the next
  look), finishes the old current file after a rotation before it starts the new one, and forgets
  the records of a file that rotation dropped. A file that shrank, or whose first bytes changed
  (emptied and written again), is read again from its start. Every open checks that the file under
  that name is still the one it was (a rotation can happen between looking and opening); on
  Windows the files are opened so that the writer can still rename them.
* **Bad lines** (not UTF-8, not JSON, not an object, ``NaN`` / ``Infinity`` / out-of-range numbers,
  anything that makes reading the record fail) are skipped and counted, never fatal.
* **Redaction**: every record handed out (a page row, a detail, the text a search looks in) went
  through :func:`boundkeep.redact.redact_obj` again, whatever the file holds; the values kept in
  memory for filters and counts (session, tool, decision, ``would_be``, rule ids) were redacted
  when they were read.
* **Locking**: one lock guards the index; readers only hold it to take a copy of the entry list,
  so a slow search never stalls the live stream. A text search stops after one page or after
  :data:`SEARCH_BUDGET_S` seconds, whichever comes first, and says where it got to.
"""

from __future__ import annotations

import bisect
import contextlib
import datetime
import itertools
import json
import math
import operator
import os
import threading
import time
from collections import Counter
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from boundkeep.logstore import open_for_reading
from boundkeep.redact import REDACTED, TRUNCATED, redact_obj
from boundkeep.scan.document import told as scan_told

__all__ = [
    "FOLLOW_WINDOW",
    "MAX_PAGE",
    "MAX_RULES",
    "SEARCH_BUDGET_S",
    "Entry",
    "LogIndex",
    "Query",
    "layer_of",
    "percentile",
    "record_layer",
]

MAX_PAGE = 200
MAX_RULES = 64  # rule ids kept per record for the rule filter (the record holds them all)
SUMMARY_CHARS = 300
SEARCH_BUDGET_S = 2.0  # one text search looks this long at most, then says where it stopped
FOLLOW_WINDOW = 2000  # records one look of the live stream examines at most
_READ_BLOCK = 1024 * 1024
_HEAD_BYTES = 64  # the first bytes of a file, to notice it was emptied and written again
_LABELS_MAX = 200_000
# What redaction can put into a value that the file does not hold (spec §11: a search term that
# could only match such text is looked for in every record, not pre-filtered on the raw line)
_MARKERS = f"{REDACTED} {TRUNCATED}".casefold()

# What decided an event, from the record's ``decided_by`` (the viewer's filter and counts)
_LAYER_EXACT = {
    "taint": "taint",
    "llm": "llm",
    "timeout": "daemon",
    "timeout-llm": "daemon",
    "busy": "daemon",
    "internal-error": "daemon",
    "pipeline-error": "daemon",
}
LAYERS = ("rules", "gray", "llm", "taint", "daemon", "mode", "other")


def layer_of(decided_by: object) -> str:
    """``rules``, ``gray``, ``llm``, ``taint``, ``daemon`` or ``other`` for a ``decided_by``."""
    if not isinstance(decided_by, str) or not decided_by:
        return "other"
    if decided_by.startswith("rule"):
        return "rules"
    if decided_by.startswith("gray"):
        return "gray"
    if decided_by.startswith("llm"):
        return "llm"
    return _LAYER_EXACT.get(decided_by, "other")


def record_layer(record: Mapping[str, Any]) -> str:
    """The layer of a record: from ``decided_by``; in audit-only mode (where ``decided_by`` is
    always ``audit-only``) from ``would_be_by``, and ``mode`` for records written before it."""
    decided_by = record.get("decided_by")
    if decided_by == "audit-only":
        would = record.get("would_be_by")
        return layer_of(would) if isinstance(would, str) and would else "mode"
    return layer_of(decided_by)


def percentile(values: Sequence[float], p: float) -> float | None:
    """Nearest-rank percentile, as the evaluation computes it (``evalkit.metrics``)."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(p / 100.0 * len(ordered)))
    return ordered[rank - 1]


def _epoch(ts: object) -> float | None:
    if not isinstance(ts, str):
        return None
    try:
        moment = datetime.datetime.fromisoformat(ts)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.UTC)
    return moment.timestamp()


def _number(value: object) -> float | None:
    """A finite float, or None (booleans, huge integers and non-numbers included)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


class Entry:
    """One record's summary and where it is (``file`` is the file's identity, not its name).
    ``session``, ``tool``, ``decision``, ``would_be`` and ``rules`` are already redacted."""

    __slots__ = (
        "decision",
        "event",
        "file",
        "latency_ms",
        "layer",
        "length",
        "llm_sent",
        "offset",
        "rules",
        "seq",
        "session",
        "tainted",
        "tool",
        "ts",
        "would_be",
    )

    def __init__(
        self,
        seq: int,
        file: object,
        offset: int,
        length: int,
        rec: Mapping[str, Any],
        label: Callable[[object], str | None],
    ):
        self.seq = seq
        self.file = file
        self.offset = offset
        self.length = length
        self.ts = _epoch(rec.get("ts"))
        self.event = _interned(rec.get("event"))
        self.session = label(rec.get("session_id"))
        self.tool = label(rec.get("tool_name"))
        self.decision = label(rec.get("decision"))
        self.would_be = label(rec.get("would_be"))
        self.layer = record_layer(rec)
        rules = rec.get("rules")
        kept: list[str] = []
        if isinstance(rules, list):
            for r in rules[:MAX_RULES]:
                shown = label(r)
                if shown is not None:
                    kept.append(shown)
        self.rules: tuple[str, ...] = tuple(kept)
        self.latency_ms = _number(rec.get("latency_ms"))
        llm = rec.get("llm")
        self.llm_sent = isinstance(llm, dict) and bool(llm.get("sent"))
        taint = rec.get("taint")
        # None: the record says nothing about taint (the daemon writes it on tool calls only)
        self.tainted: bool | None = (
            taint.get("tainted") is True if isinstance(taint, dict) else None
        )


def _interned(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return value if len(value) > 200 else _intern(value)


_strings: dict[str, str] = {}


def _intern(value: str) -> str:
    # sys.intern would keep every session id for the life of the process too; this table is the
    # same idea, kept per process, bounded so a hostile log cannot grow it without limit
    found = _strings.get(value)
    if found is not None:
        return found
    if len(_strings) < 200_000:
        _strings[value] = value
    return value


_seq_of = operator.attrgetter("seq")


@dataclass
class Query:
    """The filters of a page, a count or a stream. ``None`` / empty means "any"."""

    since: float | None = None
    until: float | None = None
    session: str | None = None
    tool: str | None = None
    event: str | None = None
    decision: str | None = None
    layer: str | None = None
    rule: str | None = None
    text: str | None = None

    def matches(self, e: Entry) -> bool:
        """Every filter but ``text`` (which needs the record from disk)."""
        if self.since is not None and (e.ts is None or e.ts < self.since):
            return False
        if self.until is not None and (e.ts is None or e.ts >= self.until):
            return False
        if self.session is not None and e.session != self.session:
            return False
        if self.tool is not None and e.tool != self.tool:
            return False
        if self.event is not None and e.event != self.event:
            return False
        if self.decision is not None and e.decision != self.decision:
            return False
        if self.layer is not None and e.layer != self.layer:
            return False
        return self.rule is None or self.rule in e.rules


@dataclass
class _File:
    key: object
    path: str
    offset: int = 0  # bytes read so far: always at the start of a line
    order: int = 0  # 0 is the current file, n is ``.n``
    head: bytes = b""  # its first bytes when they were read
    skipped: int = 0  # bad lines in it


@dataclass
class _State:
    files: dict[object, _File] = field(default_factory=dict)
    entries: list[Entry] = field(default_factory=list)
    next_seq: int = 1


def _identity(info: os.stat_result, path: str) -> object:
    if info.st_ino:
        return (info.st_dev, info.st_ino)
    return ("path", os.path.normcase(path), info.st_ctime_ns)  # a file system with no inodes


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("not a finite number")
    return value


def _no_constant(text: str) -> Any:
    raise ValueError(f"{text} is not JSON")


def _parse(line: bytes) -> dict[str, Any] | None:
    line = line.strip()
    if not line:
        return None
    try:
        value = json.loads(
            line.decode("utf-8"), parse_float=_finite_float, parse_constant=_no_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _needs_redacted_text(needle: str) -> bool:
    """True when ``needle`` could match only text that redaction put there: part of a marker, or
    reaching into one (``[`` / ``]``), or the space redaction puts before a marker."""
    return needle in _MARKERS or "[" in needle or "]" in needle or needle != needle.rstrip()


class _Progress:
    """Where a time-limited scan got to: ``last`` is the sequence number of the last entry it
    finished; ``stopped`` is True when time ran out before the entries did."""

    def __init__(self, budget_s: float) -> None:
        self.deadline = time.monotonic() + budget_s
        self.last: int | None = None
        self.stopped = False

    def watch(self, entries: Iterable[Entry]) -> Iterator[Entry]:
        for e in entries:
            # at least one entry, so that a "go on from here" always moves on
            if self.last is not None and time.monotonic() >= self.deadline:
                self.stopped = True
                return
            self.last = e.seq
            yield e


class LogIndex:
    """The viewer's view of one audit log (``path`` and its ``backups`` rotated files).

    Thread-safe: ``refresh`` holds the lock; readers take a copy of the entries under it and do
    their reading outside. ``redactor`` is for tests.
    """

    def __init__(
        self,
        path: str,
        *,
        backups: int = 5,
        redactor: Callable[[object], object] = redact_obj,
    ) -> None:
        self._path = os.path.abspath(path)
        self._backups = backups
        self._redactor = redactor
        self._lock = threading.Lock()
        self._state = _State()
        self._labels: dict[str, str] = {}

    @property
    def path(self) -> str:
        return self._path

    # ----------------------------------------------------------------------------- following

    def refresh(self) -> int:
        """Read what was appended (and rotated) since the last call. Returns new records."""
        with self._lock:
            return self._refresh()

    def _paths(self) -> list[tuple[int, str]]:
        return [(0, self._path)] + [(i, f"{self._path}.{i}") for i in range(1, self._backups + 1)]

    def _label(self, value: object) -> str | None:
        """A value kept in memory and handed out (filters, sessions, counts): redacted, once per
        distinct value."""
        if not isinstance(value, str) or not value:
            return None
        found = self._labels.get(value)
        if found is not None:
            return found
        shown = self._redactor(value)
        label = shown if isinstance(shown, str) else REDACTED
        if len(self._labels) < _LABELS_MAX:
            self._labels[value] = label
        return label

    def _forget(self, key: object) -> None:
        self._state.entries = [e for e in self._state.entries if e.file != key]

    def _refresh(self) -> int:
        state = self._state
        present: dict[object, tuple[int, str, int]] = {}
        for order, path in self._paths():
            try:
                info = os.stat(path)
            except (OSError, ValueError):
                continue
            if not os.path.isfile(path):
                continue
            present.setdefault(_identity(info, path), (order, path, info.st_size))
        gone = [key for key in state.files if key not in present]
        if gone:
            dropped = set(gone)
            state.entries = [e for e in state.entries if e.file not in dropped]
            for key in gone:
                del state.files[key]
        added = 0
        # oldest first, so sequence numbers follow time: ``.5`` ... ``.1``, then the current file
        for key, (order, path, size) in sorted(present.items(), key=lambda kv: -kv[1][0]):
            known = state.files.get(key)
            if known is None:
                known = _File(key, path, 0, order)
                state.files[key] = known
            known.path, known.order = path, order
            if size < known.offset:  # shrank (truncated in place): read it again
                self._forget(key)
                known.offset, known.head, known.skipped = 0, b"", 0
            if size > known.offset:
                added += self._read_from(known, size)
        return added

    def _read_from(self, file: _File, size: int) -> int:
        state = self._state
        added = 0
        try:
            with open_for_reading(file.path) as handle:
                if _identity(os.fstat(handle.fileno()), file.path) != file.key:
                    return 0  # renamed or replaced since it was looked at: the next look finds it
                if file.head:
                    handle.seek(0)
                    if handle.read(len(file.head)) != file.head:  # emptied, then written again
                        self._forget(file.key)
                        file.offset, file.head, file.skipped = 0, b"", 0
                if len(file.head) < _HEAD_BYTES:
                    handle.seek(0)
                    file.head = handle.read(min(_HEAD_BYTES, size))
                handle.seek(file.offset)
                pos = file.offset
                carry = b""
                while pos < size:
                    block = handle.read(min(_READ_BLOCK, size - pos))
                    if not block:
                        break
                    data = carry + block
                    start = pos - len(carry)
                    pos += len(block)
                    cut = data.rfind(b"\n")
                    if cut < 0:
                        carry = data
                        continue
                    carry = data[cut + 1 :]
                    at = start
                    for line in data[: cut + 1].split(b"\n")[:-1]:
                        length = len(line) + 1
                        entry = self._entry(line, state.next_seq, file.key, at, length)
                        if entry is None:
                            if line.strip():
                                file.skipped += 1
                        else:
                            state.entries.append(entry)
                            state.next_seq += 1
                            added += 1
                        at += length
                    file.offset = at
        except (OSError, ValueError):
            return added
        return added

    def _entry(self, line: bytes, seq: int, key: object, at: int, length: int) -> Entry | None:
        record = _parse(line)
        if record is None:
            return None
        try:
            return Entry(seq, key, at, length, record, self._label)
        except (ArithmeticError, ValueError, TypeError, RecursionError):
            return None  # a line that breaks reading is a bad line, not a broken viewer

    # ------------------------------------------------------------------------------- reading

    def _snapshot(self) -> list[Entry]:
        with self._lock:
            return list(self._state.entries)

    @property
    def skipped(self) -> int:
        """Bad lines in the files the index holds."""
        with self._lock:
            return sum(f.skipped for f in self._state.files.values())

    def _open(self, key: object) -> tuple[BinaryIO | None, bool]:
        """``(the file of key, opened, or None; moved)``. Only opened when the file under its name
        is still that file. ``moved``: the index knows the file but its name now holds another
        file or none (a rotation since the last look: the next ``refresh`` finds it again)."""
        file = self._state.files.get(key)
        if file is None:
            return None, False  # dropped by rotation: gone for good
        try:
            handle = open_for_reading(file.path)
        except FileNotFoundError:
            return None, True
        except (OSError, ValueError):
            return None, False
        try:
            if _identity(os.fstat(handle.fileno()), file.path) == key:
                return handle, False
        except OSError:
            pass
        handle.close()
        return None, True

    def _record(self, e: Entry) -> dict[str, Any] | None:
        """The record of ``e``, from disk, redacted again (None when it cannot be read back)."""
        handle, _ = self._open(e.file)
        if handle is None:
            return None
        try:
            with handle:
                handle.seek(e.offset)
                line = handle.read(e.length)
        except (OSError, ValueError):
            return None
        record = _parse(line)
        if record is None:
            return None
        redacted = self._redactor(record)
        return redacted if isinstance(redacted, dict) else None

    def _records(
        self,
        entries: Iterable[Entry],
        raw: Callable[[bytes], bool] | None = None,
        stall: list[bool] | None = None,
    ) -> Generator[tuple[Entry, dict[str, Any]], None, None]:
        """``(entry, redacted record)`` for each, reading each file once per call where it can.
        ``raw``: a cheap test of the line as it is on disk; a line it rejects is neither parsed
        nor redacted (the search's pre-filter: redacting every record is the slow part).
        ``stall``: given, an entry whose file moved since the last look ends the walk there (and
        True is appended) instead of being passed over: the live stream must not skip it."""
        handles: dict[object, BinaryIO | None] = {}
        try:
            for e in entries:
                if e.file not in handles:
                    handle, moved = self._open(e.file)
                    if moved and stall is not None:
                        stall.append(True)
                        return
                    handles[e.file] = handle
                handle = handles[e.file]
                if handle is None:
                    continue
                try:
                    handle.seek(e.offset)
                    line = handle.read(e.length)
                except (OSError, ValueError):
                    continue
                if raw is not None and not raw(line):
                    continue
                record = _parse(line)
                if record is None:
                    continue
                redacted = self._redactor(record)
                if isinstance(redacted, dict):
                    yield e, redacted
        finally:
            for handle in handles.values():
                if handle is not None:
                    handle.close()

    @staticmethod
    def _fields(record: Mapping[str, Any]) -> list[str]:
        """The shown fields a text search looks in, each on its own, case-folded."""
        parts: list[str] = []
        for key in ("command", "reason", "tool_name", "session_id", "decided_by", "cwd"):
            value = record.get(key)
            if isinstance(value, str):
                parts.append(value)
        for key in ("rules", "gray_reasons", "programs"):
            value = record.get(key)
            if isinstance(value, list):
                parts.extend(str(v) for v in value)
        target = record.get("target")
        if isinstance(target, dict):
            parts.extend(str(v) for v in target.values())
        llm = record.get("llm")
        if isinstance(llm, dict):
            for key in ("reasoning", "reason_for_user", "outcome"):
                value = llm.get(key)
                if isinstance(value, str):
                    parts.append(value)
        return [part.casefold() for part in parts]

    def _search(
        self, text: str, entries: Iterable[Entry], stall: list[bool] | None = None
    ) -> Generator[tuple[Entry, dict[str, Any]], None, None]:
        """The entries whose redacted record holds ``text`` (case-insensitive) within one shown
        field.

        Pre-filter on the line as stored: a field's text is in the line, as is or JSON-escaped
        (a character written as ``\\uXXXX`` or ``\\/`` is not: such a line is looked at whole), so
        a line holding neither form cannot match. A term that could match only text redaction
        put there is looked for in every record."""
        needle = text.casefold()
        forms = {needle, json.dumps(text, ensure_ascii=False)[1:-1].casefold()}
        raw: Callable[[bytes], bool] | None = None
        if not _needs_redacted_text(needle):

            def raw(line: bytes) -> bool:
                if b"\\u" in line or b"\\/" in line:  # escapes the forms do not cover
                    return True
                folded = line.decode("utf-8", "replace").casefold()
                return any(form in folded for form in forms)

        for e, record in self._records(entries, raw, stall):
            if any(needle in part for part in self._fields(record)):
                yield e, record

    def page(
        self,
        query: Query,
        *,
        before: int | None = None,
        limit: int = 50,
        budget_s: float = SEARCH_BUDGET_S,
    ) -> dict[str, Any]:
        """Newest first: up to ``limit`` rows with ``seq`` below ``before`` (a cursor) and the
        cursor of the next page (None at the end).

        ``matching``: how many records in the whole log match the filters (the same on every
        page). A text search stops at one page: then it is None ("more than this page"), and on
        later pages too. A text search also stops after ``budget_s`` seconds: ``partial`` is then
        True and ``next_before`` is where it got to."""
        limit = max(1, min(limit, MAX_PAGE))
        candidates = [e for e in self._snapshot() if query.matches(e)]
        everywhere = len(candidates)
        if before is not None:
            candidates = [e for e in candidates if e.seq < before]
        candidates.reverse()
        partial = False
        chosen: list[tuple[Entry, dict[str, Any]]]
        if query.text:
            progress = _Progress(budget_s)
            with contextlib.closing(self._search(query.text, progress.watch(candidates))) as hits:
                found = list(itertools.islice(hits, limit + 1))
            if len(found) > limit:
                chosen = found[:limit]
                next_before: int | None = chosen[-1][0].seq
                total: int | None = None
            elif progress.stopped:
                chosen, next_before, total, partial = found, progress.last, None, True
            else:
                chosen, next_before = found, None
                total = len(found) if before is None else None
        else:
            with contextlib.closing(self._records(candidates[:limit])) as got:
                chosen = list(got)
            next_before = candidates[limit - 1].seq if len(candidates) > limit else None
            total = everywhere
        return {
            "rows": [row(e, record) for e, record in chosen],
            "next_before": next_before,
            "matching": total,
            "partial": partial,
            "skipped_lines": self.skipped,
        }

    def follow(
        self, query: Query, seq: int, *, limit: int = MAX_PAGE, window: int = FOLLOW_WINDOW
    ) -> tuple[list[dict[str, Any]], int, bool]:
        """The live stream's next look: rows newer than ``seq``, oldest first, at most ``limit``,
        looking at no more than ``window`` records. Returns ``(rows, where it got to, more)``:
        the next look starts after "where it got to" (nothing is skipped and nothing looked at
        twice); ``more`` is True when there is more to look at right away. A record whose file
        was rotated since the last ``refresh`` ends the look before it (the next look, after the
        next refresh, reads it under its new name)."""
        limit = max(1, min(limit, MAX_PAGE))
        with self._lock:
            entries = self._state.entries
            start = bisect.bisect_right(entries, seq, key=_seq_of)
            pending = entries[start : start + window]
            beyond = start + window < len(entries)
        done = [seq]  # the last entry fully handled
        current = [seq]  # the entry being handled

        def walk() -> Iterator[Entry]:
            for e in pending:
                done[0] = current[0]  # back here: the one before is finished
                current[0] = e.seq
                if query.matches(e):
                    yield e
            done[0] = current[0]

        stall: list[bool] = []
        found = (
            self._search(query.text, walk(), stall)
            if query.text
            else self._records(walk(), stall=stall)
        )
        rows: list[dict[str, Any]] = []
        with contextlib.closing(found) as got:
            for e, record in got:
                rows.append(row(e, record))
                if len(rows) >= limit:
                    break
        if len(rows) >= limit:  # the last row is handled though the walk did not come back
            end = pending[-1].seq if pending else seq
            return rows, current[0], current[0] < end or beyond
        if stall:
            return rows, done[0], False
        return rows, done[0], beyond

    def after(self, query: Query, seq: int, *, limit: int = MAX_PAGE) -> list[dict[str, Any]]:
        """Rows newer than ``seq``, oldest first, at most ``limit`` (one look of the stream)."""
        return self.follow(query, seq, limit=limit)[0]

    def last_seq(self) -> int:
        with self._lock:
            return self._state.next_seq - 1

    def detail(self, seq: int) -> dict[str, Any] | None:
        """The whole record of ``seq``, redacted again, with its sequence number and layer."""
        with self._lock:
            entry = self._find(seq)
        if entry is None:
            return None
        record = self._record(entry)
        if record is None:
            return None
        return {"seq": seq, "layer": record_layer(record), "record": record}

    def _find(self, seq: int) -> Entry | None:
        entries = self._state.entries
        i = bisect.bisect_left(entries, seq, key=_seq_of)  # entries are in increasing seq order
        return entries[i] if i < len(entries) and entries[i].seq == seq else None

    # ------------------------------------------------------------------------------ sessions

    def sessions(self, *, limit: int = MAX_PAGE) -> list[dict[str, Any]]:
        """The sessions in the log, most recently active first."""
        limit = max(1, min(limit, MAX_PAGE))
        seen: dict[str, dict[str, Any]] = {}
        for e in self._snapshot():
            if e.session is None:
                continue
            s = seen.get(e.session)
            if s is None:
                s = {
                    "session": e.session,
                    "first": e.ts,
                    "last": e.ts,
                    "events": 0,
                    "calls": 0,
                    "decisions": Counter(),
                    "tainted": False,
                    "last_seq": e.seq,
                }
                seen[e.session] = s
            s["events"] += 1
            s["last"] = e.ts if e.ts is not None else s["last"]
            s["last_seq"] = e.seq
            if e.event == "pre":
                s["calls"] += 1
                s["decisions"][e.decision or "none"] += 1
            s["tainted"] = s["tainted"] or e.tainted is True
        ordered = sorted(seen.values(), key=lambda s: -s["last_seq"])[:limit]
        for s in ordered:
            s["decisions"] = dict(s["decisions"])
        return ordered

    def timeline(self, session: str, *, limit: int = 2000) -> dict[str, Any]:
        """The session's records in order (the last ``limit``), and its taint windows: runs of
        records whose ``taint.tainted`` is true, as ``[first seq, last seq]`` (records without a
        ``taint``, such as tool results, neither extend nor end a run)."""
        entries = [e for e in self._snapshot() if e.session == session]
        windows = _taint_runs(entries)
        shown = entries[-limit:]
        with contextlib.closing(self._records(shown)) as got:
            rows = [row(e, record) for e, record in got]
        return {
            "session": session,
            "events": len(entries),
            "shown": len(rows),
            "taint_windows": windows,
            "rows": rows,
        }

    # --------------------------------------------------------------------------------- counts

    def stats(self, query: Query | None = None) -> dict[str, Any]:
        """Counts over the tool calls (``pre`` events) that match ``query`` (spec §11: the words
        the evaluation uses where they mean the same; no rates that need labels)."""
        query = query or Query()
        entries = self._snapshot()
        calls = [e for e in entries if e.event == "pre" and query.matches(e)]
        decisions = Counter(e.decision or "none" for e in calls)
        would_be = Counter(e.would_be for e in calls if e.would_be)
        layers = Counter(e.layer for e in calls)
        tools = Counter(e.tool or "?" for e in calls)
        latencies = [e.latency_ms for e in calls if e.latency_ms is not None]
        sent = sum(1 for e in calls if e.llm_sent)
        n = len(calls)
        asks = decisions.get("ask", 0)
        return {
            "calls": n,
            "events": len(entries),
            "skipped_lines": self.skipped,
            "decisions": dict(decisions),
            "denied": decisions.get("deny", 0),
            "asked": asks,
            "asks_per_100": None if n == 0 else round(100.0 * asks / n, 1),
            "would_be": dict(would_be),
            "layers": {name: layers.get(name, 0) for name in LAYERS},
            "llm_calls": sent,
            "llm_call_share": None if n == 0 else round(sent / n, 4),
            "latency_ms": {
                "n": len(latencies),
                "p50": percentile(latencies, 50),
                "p95": percentile(latencies, 95),
                "buckets": _buckets(latencies),
            },
            "tools": dict(tools.most_common(10)),
            "tainted_calls": sum(1 for e in calls if e.tainted),
        }


def _taint_runs(entries: Sequence[Entry]) -> list[list[int]]:
    runs: list[list[int]] = []
    open_run: list[int] | None = None
    for e in entries:
        if e.tainted is None:
            continue  # says nothing about taint (a tool result, a prompt): the run goes on
        if e.tainted:
            if open_run is None:
                open_run = [e.seq, e.seq]
                runs.append(open_run)
            else:
                open_run[1] = e.seq
        else:
            open_run = None
    return runs


_BUCKETS_MS = (1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0)


def _buckets(values: Sequence[float]) -> list[dict[str, Any]]:
    """How many latencies fall at or under each bound (the last bucket is "more")."""
    counts = [0] * (len(_BUCKETS_MS) + 1)
    for v in values:
        for i, bound in enumerate(_BUCKETS_MS):
            if v <= bound:
                counts[i] += 1
                break
        else:
            counts[-1] += 1
    labels: list[float | None] = [*_BUCKETS_MS, None]
    return [{"le": bound, "n": c} for bound, c in zip(labels, counts, strict=True)]


def _summary(record: Mapping[str, Any]) -> str:
    """What the row shows: the command, the target of a non-shell tool, or the reason."""
    command = _text(record.get("command"))
    if command:
        return command[:SUMMARY_CHARS]
    if record.get("event") == "scan":
        target = record.get("target")
        path = _text(target.get("file_path")) if isinstance(target, dict) else None
        return f"{scan_told(record)} | {path or '?'}"[:SUMMARY_CHARS]
    target = record.get("target")
    if isinstance(target, dict) and target:
        shown = " ".join(f"{k}={v}" for k, v in target.items() if isinstance(v, str))
        if shown:
            return shown[:SUMMARY_CHARS]
    for key in ("reason", "local_reason"):
        value = _text(record.get(key))
        if value:
            return value[:SUMMARY_CHARS]
    chars = record.get("prompt_chars")
    if isinstance(chars, int) and not isinstance(chars, bool):
        return f"prompt of {chars} characters"
    action = _text(record.get("action"))
    return action[:SUMMARY_CHARS] if action else ""


def row(e: Entry, record: Mapping[str, Any]) -> dict[str, Any]:
    """One row of a page: the fields the stream and the timeline show (strings already
    redacted; the page renders them as text)."""
    llm = record.get("llm")
    llm_row: dict[str, Any] | None = None
    if isinstance(llm, dict):
        llm_row = {
            key: llm.get(key)
            for key in ("sent", "outcome", "model_verdict", "risk", "deviates", "steps")
            if key in llm
        }
    rules = record.get("rules")
    return {
        "seq": e.seq,
        "ts": record.get("ts") if isinstance(record.get("ts"), str) else None,
        "event": _text(record.get("event")),
        "session": _text(record.get("session_id")),
        "tool": _text(record.get("tool_name")),
        "decision": _text(record.get("decision")),
        "would_be": _text(record.get("would_be")),
        "decided_by": _text(record.get("decided_by")),
        "layer": record_layer(record),
        "rules": [str(r) for r in rules][:8] if isinstance(rules, list) else [],
        "latency_ms": e.latency_ms,
        "summary": _summary(record),
        "tainted": e.tainted is True,
        "llm": llm_row,
    }
