"""How many documents were scanned in the last days, from the audit log (spec §11 "内容扫描",
revision 78): a reason like ``low-memory`` can go on for weeks without anybody noticing.

Only what has not been rotated away is counted. Used by ``boundkeep doctor`` and by the home page,
which looks every few seconds: what was read of a file is kept, and only its new end is read.
"""

from __future__ import annotations

import datetime
import json
import os
import threading
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from boundkeep.logstore import open_for_reading
from boundkeep.paths import audit_log_file
from boundkeep.scan.document import FOUND, NOTHING_FOUND

DAYS: Final = 7
_MARK: Final = b'"event":"scan"'  # as ``AuditLog`` writes it; a look before the JSON is parsed
_BACKUPS: Final = 5
_READ: Final = 1 << 20


@dataclass(frozen=True)
class Counts:
    scanned: int
    not_scanned: Mapping[str, int]  # by reason; an empty file is not one that should have been
    not_paused: int = 0  # of all: the scan went on, or stayed stopped, against a decision

    @property
    def missed(self) -> int:
        return sum(self.not_scanned.values())

    @property
    def mostly_missed(self) -> bool:
        return self.missed > self.scanned


@dataclass
class _Read:
    offset: int = 0
    # (when, "" or why not, did the pause fail)
    seen: list[tuple[float, str, bool]] = field(default_factory=list)


_lock = threading.Lock()
_files: dict[tuple[int, int], _Read] = {}


def count(home: str, *, now: float | None = None, days: int = DAYS) -> Counts:
    """Never raises: a file that cannot be read is left out."""
    since = (time.time() if now is None else now) - days * 86400
    base = audit_log_file(home)
    reasons: Counter[str] = Counter()
    scanned = not_paused = 0
    with _lock:
        met: dict[tuple[int, int], _Read] = {}
        for path in (base, *(f"{base}.{n}" for n in range(1, _BACKUPS + 1))):
            try:
                with open_for_reading(path) as file:
                    info = os.fstat(file.fileno())
                    key = (info.st_dev, info.st_ino)
                    known = _files.get(key) or _Read()
                    if known.offset > info.st_size:  # emptied and written again
                        known = _Read()
                    _go_on(file, known)
            except (OSError, ValueError):
                continue
            met[key] = known
        _files.clear()
        _files.update(met)
        for known in met.values():
            for when, why, failed in known.seen:
                if when < since:
                    continue
                not_paused += failed
                if why:
                    reasons[why] += 1
                else:
                    scanned += 1
    return Counts(scanned, dict(reasons.most_common()), not_paused)


def _go_on(file: Any, known: _Read) -> None:
    file.seek(known.offset)
    while lines := file.readlines(_READ):
        for line in lines:
            if not line.endswith(b"\n"):
                return  # still being written: read again next time
            known.offset += len(line)
            if _MARK in line and (one := _entry(line)) is not None:
                known.seen.append(one)


def _entry(line: bytes) -> tuple[float, str, bool] | None:
    try:
        record = json.loads(line)
        when = datetime.datetime.fromisoformat(record["ts"]).timestamp()
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        return None
    if record.get("event") != "scan":
        return None  # a command that contains the words
    failed = bool(record.get("not_paused"))
    if record.get("result") in (FOUND, NOTHING_FOUND):
        return when, "", failed
    reason = record.get("reason")
    if reason == "empty":
        return None
    return when, reason if isinstance(reason, str) and reason else "unknown", failed
