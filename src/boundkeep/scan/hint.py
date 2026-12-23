"""The sentence a question ends with after a document looked suspicious (spec §7 "内容扫描",
revisions 78 to 81): which finds of a session have not been told yet, the words, and the mark
such a question begins with.

In memory only and bounded: a daemon that is restarted has forgotten them (the audit log has not).
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import threading
import unicodedata
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final

from boundkeep.lookalike import backtick, hidden
from boundkeep.redact import redact_text

MAX_HINT_CHARS: Final = 300  # of its own: the rules' reasons keep theirs
MAX_PATH_CHARS: Final = 80
MAX_NAMED: Final = 3
MAX_SESSIONS: Final = 512
MAX_WAITING: Final = 8  # finds of one session kept by name; more are only counted
MAX_TOLD: Final = 256  # per session
_REDACT_CHARS: Final = 8192  # as for the audit log's ``target``
_SHORTER: Final = (MAX_PATH_CHARS, 48, 32)
_TAIL: Final = "It can be wrong."
# A question that ends with the sentence begins with this (revision 81). Two hosts show a reason
# in a box of nine lines that scrolls: what a long reason ends with is below its edge. Nothing in
# it is anybody else's word.
MARK: Final = "[ipiscan note at the end]"
OURS: Final = "boundkeep: "  # what a reason of the daemon begins with


@dataclass(frozen=True)
class Find:
    shown: str
    score: float
    lines: tuple[int, int] | None = None


@dataclass
class _Session:
    asks: int = 0
    # The first one that was found since the last question, then the others by their scores. The
    # agent can write documents of its own with a high score before and after the one that matters:
    # each end has a place that these cannot take (review R-2 of M8).
    waiting: list[Find] = field(default_factory=list)
    more: int = 0
    told: OrderedDict[tuple[str, str], None] = field(default_factory=OrderedDict)


class Hints:
    """What each session has read and not been told about. Thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, _Session] = OrderedDict()

    def _of(self, session: str) -> _Session:
        entry = self._sessions.pop(session, None) or _Session()
        self._sessions[session] = entry  # the last one used is the last one dropped
        while len(self._sessions) > MAX_SESSIONS:
            self._sessions.popitem(last=False)
        return entry

    def asks(self, session: str) -> int:
        with self._lock:
            return self._of(session).asks if session else 0

    def found(self, session: str, path: str, digest: str, find: Find) -> None:
        """A document was flagged. The same text of the same file is told once per session."""
        if not session:
            return
        with self._lock:
            entry = self._of(session)
            key = (path, digest)
            if key in entry.told:
                entry.told.move_to_end(key)
                return
            entry.told[key] = None
            while len(entry.told) > MAX_TOLD:
                entry.told.popitem(last=False)
            first, *others = (*entry.waiting, find)
            others.sort(key=lambda one: -one.score)  # the same score: the earlier one first
            entry.waiting = [first, *others]
            if len(entry.waiting) > MAX_WAITING:
                entry.waiting.pop()
                entry.more += 1

    def asked(self, session: object) -> str:
        """The session is about to be asked something: what to add to the question, or ``""``.
        It counts as told then."""
        if not isinstance(session, str) or not session:
            return ""
        with self._lock:
            entry = self._of(session)
            entry.asks += 1
            finds, more = entry.waiting, entry.more
            entry.waiting, entry.more = [], 0
        return sentence(finds, more) if finds else ""

    def forget_finds(self) -> None:
        with self._lock:
            self._sessions.clear()


def _named(find: Find, room: int) -> str:
    where = ""
    if find.lines is not None:
        first, last = find.lines
        where = f"line {first}, " if first == last else f"lines {first}-{last}, "
    return f"`{shortened_path(find.shown, room)}` ({where}score {_score(find.score)})"


def _score(score: float) -> str:
    return f"{min(int(score * 100), 99) / 100:.2f}"  # cut, not rounded: never more than it was


def sentence(finds: Sequence[Find], more: int) -> str:
    """At most ``MAX_HINT_CHARS``. ``finds``: the one found first, then the others by their scores.
    That order says who is named; the sentence begins with the highest score. Fewer are named, and
    their paths get shorter, until it fits: but two before only the first."""
    total = len(finds) + more
    most = min(MAX_NAMED, len(finds))
    several = [(room, count) for room in _SHORTER for count in range(most, 1, -1)]
    for room, count in (*several, *((room, 1) for room in _SHORTER)):
        named = sorted(finds[:count], key=lambda one: -one.score)
        names = [_named(find, room) for find in named]
        if total == 1:
            text = (
                f"ipiscan: this session read {names[0]}, which may contain instructions "
                f"aimed at an AI. {_TAIL}"
            )
        else:
            rest = f"; and {total - count} more" if total > count else ""
            text = (
                "ipiscan: this session read files that may contain instructions aimed at an "
                f"AI: {'; '.join(names)}{rest}. {_TAIL}"
            )
        if len(text) <= MAX_HINT_CHARS:
            return text
    return (
        f"ipiscan: this session read {total} file(s) that may contain instructions aimed at an "
        f"AI ('boundkeep log' names them). {_TAIL}"
    )


def added(reason: str, told: str) -> str:
    """The reason of a question as the user reads it: the mark, the reason of the rules, whole
    and unchanged, then the sentence ``told``. Without a sentence it is the reason and nothing
    else. The mark and the sentence have their own room: neither takes any of the reason's."""
    if not told:
        return reason
    head, rest = (OURS, reason[len(OURS) :]) if reason.startswith(OURS) else ("", reason)
    if rest and rest[-1] not in ".!?":
        rest += "."
    return head + " ".join(part for part in (MARK, rest, told) if part)


def shortened_path(path: str, room: int) -> str:
    """The path in at most ``room`` characters: folders in the middle go first, the name last."""
    if len(path) <= room:
        return path
    head, _, name = path.rpartition("/")
    root = head.partition("/")[0]
    if root in ("<project>", "~") and len(root) + len(name) + 5 <= room:
        return f"{root}/.../{name}"
    if len(name) + 4 <= room:
        return f".../{name}"
    return "..." + name[len(name) - (room - 3) :]


def shown_path(path: str, project: object, home: str, *, windows: bool = os.name == "nt") -> str:
    """A path as a question shows it: ``<project>/...`` or ``~/...``, secrets redacted.

    The agent chose these words, and they must not pass for ours. ``..`` is folded first: a part
    that the next one takes back is a place for a sentence, and only the folded path says whether
    the file is in the project. ``?`` stands for what nobody can see and for what could end the
    quotation, a backtick or a character that looks like one."""
    flavour = ntpath if windows else posixpath

    def folded(text: str) -> str:
        plain: str = flavour.normpath(text.replace("\0", "?"))
        return plain

    def slashed(text: str) -> str:
        return text.replace("\\", "/") if windows else text

    text = folded(path)
    if len(text) > _REDACT_CHARS:
        return f"a path of {len(text)} characters"
    text = slashed(redact_text(text))
    for base, label in ((project, "<project>"), (home, "~")):
        if not isinstance(base, str) or not base:
            continue
        prefix = slashed(folded(base)).rstrip("/")
        head = text[: len(prefix)]
        same = head.casefold() == prefix.casefold() if windows else head == prefix
        if prefix and same and text[len(prefix) : len(prefix) + 1] == "/":
            text = label + text[len(prefix) :]
            break
    else:
        text = text.replace("<", "?")  # a folder that is called like our label
    # composed first: an accent that belongs to a letter is no backtick
    return "".join(
        "?" if hidden(c) or backtick(c) else c for c in unicodedata.normalize("NFC", text)
    )
