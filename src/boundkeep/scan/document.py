"""What of a ``Read`` is scanned, and what came of it (spec §7 "内容扫描", revision 78).

``of_event`` looks at the PostToolUse of a ``Read``: the name of the file and the shape of the
answer, never at the disk. The text it takes is the one the model was given, without line numbers
(measured with Claude Code 2.1.354, docs/hook-behavior.md).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from boundkeep.docnames import is_document

FOUND: Final = "found"
NOTHING_FOUND: Final = "nothing-found"  # which is not "safe": the detector misses attacks
NOT_SCANNED: Final = "not-scanned"
# A reason of NOT_SCANNED: the time ran out while calls were judged and the scan stood still.
# Not a failure of the scanner (revision 81).
PAUSED: Final = "paused"

MAX_CHARS: Final = 262_144
MAX_ID_CHARS: Final = 200
_SURROGATE: Final = re.compile("[\ud800-\udfff]")


@dataclass(frozen=True)
class Document:
    """One text to scan. ``problem``: why it cannot be, known before anybody tried."""

    session: str
    tool_use_id: str
    path: str  # as Claude Code gave it
    shown: str  # as the user sees it in a question
    text: str = field(default="", repr=False)  # goes to the child and nowhere else
    start_line: int | None = None
    partial: bool = False
    problem: str = ""
    asks: int = 0  # how many questions the session had seen when this was queued


@dataclass(frozen=True)
class Outcome:
    result: str
    reason: str = ""  # of NOT_SCANNED
    digest: str = ""  # SHA-256 of the text
    score: float | None = None
    lines: tuple[int, int] | None = None  # of the chunk with the highest score
    chunks: int | None = None
    ms: int | None = None
    cached: bool = False
    # why it did not stand still while a call was judged, a code of ``pause`` (revision 80)
    not_paused: str = ""
    # for how long the scan stood still for decisions while this was the scanner's work (81)
    paused_ms: int = 0


def told(record: Mapping[str, Any]) -> str:
    """What a ``scan`` record says, for the log's rows: ``found 0.97, lines 12-30`` or
    ``not-scanned (low-memory)``. Only values of the kinds the daemon writes."""
    result, reason = record.get("result"), record.get("reason")
    if not isinstance(result, str):
        return ""
    if result == NOT_SCANNED:
        return f"{result} ({reason})" if isinstance(reason, str) and reason else result
    score, lines = record.get("score"), record.get("lines")
    text = result
    if isinstance(score, int | float) and not isinstance(score, bool):
        text += f" {score:.2f}"
    whole = isinstance(lines, list) and all(type(line) is int for line in lines)
    if result == FOUND and isinstance(lines, list) and whole and len(lines) == 2:
        text += f", lines {lines[0]}-{lines[1]}"
    return text


def _number(value: object, least: int) -> int | None:
    return value if type(value) is int and value >= least else None


def of_event(payload: Mapping[str, Any], shown: str) -> Document | None:
    """The document of a PostToolUse, or None when it is none of the scanner's business."""
    given = payload.get("tool_input")
    path = given.get("file_path") if isinstance(given, Mapping) else None
    if payload.get("tool_name") != "Read" or not isinstance(path, str) or not is_document(path):
        return None

    def made(**fields: Any) -> Document:
        ids = (payload.get("session_id"), payload.get("tool_use_id"))
        session, call = (one if isinstance(one, str) else "" for one in ids)
        return Document(session[:MAX_ID_CHARS], call[:MAX_ID_CHARS], path, shown, **fields)

    response = payload.get("tool_response")
    if not isinstance(response, Mapping):
        return made(problem="no-text")
    if "_elided_chars" in response:  # by the hook client: only the length came
        return made(problem="elided")
    file = response.get("file")
    text = file.get("content") if isinstance(file, Mapping) else None
    if response.get("type") != "text" or not isinstance(file, Mapping) or not isinstance(text, str):
        return made(problem="no-text")
    start = _number(file.get("startLine"), 1)
    count, total = _number(file.get("numLines"), 0), _number(file.get("totalLines"), 0)
    partial = bool(
        (start is not None and start > 1)
        or (count is not None and total is not None and count < total)
    )
    if not text.strip():
        return made(problem="empty", partial=partial)
    if len(text) > MAX_CHARS:
        return made(problem="too-large", partial=partial)
    # Half a character (a UTF-16 file can hold one) is what the model gets as U+FFFD; the detector
    # refuses it, and that must not be a way around the scan. One for one: positions stay.
    text = _SURROGATE.sub("\ufffd", text)
    return made(text=text, start_line=start, partial=partial)


def lines_of(document: Document, start: int, end: int) -> tuple[int, int] | None:
    """The lines of the file that characters ``start`` to ``end`` of the text are on."""
    first = document.start_line
    if first is None:
        return None
    text = document.text
    # a chunk often begins with the newline before its first word and ends with one
    while start < end - 1 and text[start].isspace():
        start += 1
    while end - 1 > start and text[end - 1].isspace():
        end -= 1
    from_line = first + text.count("\n", 0, start)
    return from_line, from_line + text.count("\n", start, max(start, end - 1))
