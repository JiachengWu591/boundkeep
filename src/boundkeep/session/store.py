"""Session state in SQLite (WAL): taint marks and the task intent, per Claude Code ``session_id``.

What is stored, and nothing else: per session when it was first and last seen, how many asks of
the taint step the user approved and saw run since the latest call of a taint source (NULL: no
source so far), the names of the sources (at most ``MAX_SOURCES``) and the ``tool_use_id`` of the
asks still waiting for their PostToolUse (``pending_asks``, at most ``MAX_PENDING_ASKS`` per
session; revision 8, P-R3); the calls the LLM audit did not allow, as the programs of their gray
actions with the ``tool_use_id`` of an ask (``llm_refusals``, at most ``MAX_REFUSALS_KEPT`` per
session; revision 61); and, only while an LLM audit is
configured, the user's latest prompts as ``intent.extract_intent`` leaves them (IDE blocks removed,
pasted text left out, secrets redacted, cut). Apart from the sessions, the places written by
sessions that read untrusted content (``session.marks``: canonical keys of project directories or
paths, at most ``MAX_MARKS``), with when they were marked, the names of the source tools and the
kinds of call that marked them. No tool input, no tool output, no file content.

Taint (PROJECT_SPEC.md §7, revisions 7 and 8): a session is *tainted* from a call of a taint
source until ``window`` asks of the taint step were approved and their tools ran (``taint_asked``
records the ask, the PostToolUse of the same ``tool_use_id`` counts it; P-F6: harmless calls do not
use the window up; P-R3: refused or unseen asks do not either); a session has *read untrusted
content* once any source was called (sticky: the window does not end it, only a new session does:
``/clear`` gives a new session_id, resume and compact keep it, docs/hook-behavior.md E9; a fork or a
resume the store does not know starts as having read it, ``session_start``, P-R9; so does a session
whose SessionStart was missed where every install registers that hook, ``unknown_inherited``,
revision 9, P-S1). A source is also a shell call that reads remote text (``source_seen``, P-R5). A
source is marked when its PreToolUse arrives and again when its PostToolUse does: the hook client
drops a failed PostToolUse silently (it has no decision to degrade to), so marking only there would
fail open; marking at PreToolUse may count a call that is then refused, which is the safe direction.
Project marks (``mark_written``; P-F1) outlive the sessions: cleanup leaves them, only
``clear_marks`` (the user's ``boundkeep taint clear``) removes them.

Concurrency: one connection and one lock per store; every read-modify-write runs in a ``BEGIN
IMMEDIATE`` transaction, so the call counter of parallel tool calls never loses an update, also
when another process (another store on the same file) writes at the same time: it waits up to the
busy timeout. WAL with ``synchronous=NORMAL``: a commit does not wait for the disk, a crash of the
machine (not of the process) may lose the last commits.

Failure: no method raises. A tool call whose state cannot be read or written comes back
``UNKNOWN``, which the pipeline treats as tainted (fail closed); writes report False. The latest
error is ``last_error`` (no session ids or text in it).

Cleanup (``cleanup``): sessions idle for ``RETENTION_S`` go, with their prompts; above
``MAX_SESSIONS`` the least recently active go first. The retention is long on purpose: a resumed
session keeps its session_id, and forgetting its row would forget that untrusted content is in its
context.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace

from boundkeep.session.facts import (
    NO_SESSION_START_SOURCE,
    REFUSED_ALL,
    UNKNOWN,
    SessionFacts,
    is_taint_source,
)
from boundkeep.session.marks import ALL_LOCATIONS, MAX_MARKS, location_key, within

SCHEMA_VERSION = 5
RETENTION_S = 30 * 24 * 3600
MAX_SESSIONS = 5000
MAX_SOURCES = 16
MAX_SOURCE_CHARS = 128
MAX_SESSION_ID_CHARS = 200
MAX_PROMPTS_KEPT = 10
MAX_PROMPT_CHARS = 4000
BUSY_TIMEOUT_S = 2.0
TOUCH_EVERY_S = 3600.0  # last_seen of a session that needs no other write is refreshed this often
# taint_asks stops counting here: beyond the largest window the policy allows
# (policy.schema.MAX_TAINT_WINDOW, 1000; a unit test keeps the two in step) it changes nothing.
# Not imported: the policy package imports the matcher, which imports session.facts.
COUNT_CAP = 1001
MAX_PENDING_ASKS = 64  # asks of one session still waiting for their PostToolUse (P-R3)
MAX_TOOL_USE_ID_CHARS = 128
# Calls of one session the LLM audit did not allow (revision 61): the records kept, above
# policy.schema.MAX_SESSION_REFUSALS (a unit test keeps the two in step), and per record the
# programs and their length. Past the cap one record stands for every program (``REFUSED_ALL``).
MAX_REFUSALS_KEPT = 64
MAX_REFUSAL_PROGRAMS = 8
MAX_PROGRAM_CHARS = 128
# SessionStart sources of a session with a fresh context; any other (resume, compact, fork, a
# value we do not know) carries an old one (revision 8, P-R9; docs/hook-behavior.md)
FRESH_SESSION_SOURCES = frozenset({"startup", "clear"})
INHERITED_PREFIX = "inherited:"

_PENDING_TABLE = (
    "CREATE TABLE IF NOT EXISTS pending_asks ("
    " session_id TEXT NOT NULL,"
    " tool_use_id TEXT NOT NULL,"
    " seq INTEGER NOT NULL,"
    " at REAL NOT NULL,"
    " PRIMARY KEY (session_id, tool_use_id)"
    ") WITHOUT ROWID"
)
_MARKS_TABLE = (
    "CREATE TABLE IF NOT EXISTS project_marks ("
    " location TEXT PRIMARY KEY,"
    " first_marked REAL NOT NULL,"
    " last_marked REAL NOT NULL,"
    " sources TEXT NOT NULL DEFAULT '[]'"
    ") WITHOUT ROWID"
)
_MARK_KINDS_COLUMN = "ALTER TABLE project_marks ADD COLUMN kinds TEXT NOT NULL DEFAULT '[]'"
# tool_use_id: an ask waiting for its PostToolUse (the user approved it and it ran: the record
# goes); NULL for a deny, an ask without a usable id and the record of every program
_REFUSALS_TABLE = (
    "CREATE TABLE IF NOT EXISTS llm_refusals ("
    " session_id TEXT NOT NULL,"
    " seq INTEGER NOT NULL,"
    " tool_use_id TEXT,"
    " programs TEXT NOT NULL DEFAULT '[]',"
    " at REAL NOT NULL,"
    " PRIMARY KEY (session_id, seq)"
    ") WITHOUT ROWID"
)
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS sessions ("
    " session_id TEXT PRIMARY KEY,"
    " first_seen REAL NOT NULL,"
    " last_seen REAL NOT NULL,"
    " taint_asks INTEGER,"
    " sources TEXT NOT NULL DEFAULT '[]'"
    ") WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS sessions_last_seen ON sessions (last_seen)",
    "CREATE TABLE IF NOT EXISTS prompts ("
    " session_id TEXT NOT NULL,"
    " seq INTEGER NOT NULL,"
    " at REAL NOT NULL,"
    " text TEXT NOT NULL,"
    " PRIMARY KEY (session_id, seq)"
    ") WITHOUT ROWID",
    _MARKS_TABLE,
    _PENDING_TABLE,
    _MARK_KINDS_COLUMN,
    _REFUSALS_TABLE,
)
# Schema 1 counted every call since the latest source; schema 2 counts the taint step's asks
# (revision 7, P-F6). An old count says nothing about asks, so every session that read untrusted
# content starts its window again (the safe direction).
_MIGRATE_1_TO_2 = (
    "ALTER TABLE sessions RENAME COLUMN calls_since_taint TO taint_asks",
    "UPDATE sessions SET taint_asks = 0 WHERE taint_asks IS NOT NULL",
    _MARKS_TABLE,
)
# Schema 3 counts an ask once its tool ran (revision 8, P-R3): the asks waiting for that. The
# counts of schema 2 are kept: they are at most what schema 3 would have counted.
_MIGRATE_2_TO_3 = (_PENDING_TABLE,)
# Schema 4 says what kind of call marked a place (revision 9, P-S7); of an old mark it is not known.
_MIGRATE_3_TO_4 = (_MARK_KINDS_COLUMN,)
# Schema 5 keeps the calls the LLM audit did not allow (revision 61); there were none before.
_MIGRATE_4_TO_5 = (_REFUSALS_TABLE,)


@dataclass(frozen=True, slots=True)
class Mark:
    """One project mark as ``boundkeep taint list`` and ``doctor`` show it."""

    location: str
    first_marked: float
    last_marked: float
    sources: tuple[str, ...]
    kinds: tuple[str, ...] = ()  # what kind of call marked it (``marks.KIND_*``); may be unknown


def usable_session_id(value: object) -> str | None:
    if (
        isinstance(value, str)
        and 0 < len(value) <= MAX_SESSION_ID_CHARS
        and value.isprintable()
        and value == value.strip()
    ):
        return value
    return None


def _usable_tool_use_id(value: object) -> str | None:
    if (
        isinstance(value, str)
        and 0 < len(value) <= MAX_TOOL_USE_ID_CHARS
        and value.isprintable()
        and value == value.strip()
    ):
        return value
    return None


def _source_name(tool: str) -> str:
    name = "".join(ch if ch.isprintable() else "?" for ch in tool[:MAX_SOURCE_CHARS])
    return name or "?"


def _sources_of(raw: object) -> list[str]:
    try:
        value = json.loads(raw) if isinstance(raw, str) else []
    except ValueError:
        return []
    if not isinstance(value, list):
        return []
    return [s for s in value if isinstance(s, str)][:MAX_SOURCES]


def _with_source(current: list[str], tool: str) -> str:
    name = _source_name(tool)
    if name not in current and len(current) < MAX_SOURCES:
        current = [*current, name]
    return json.dumps(current, ensure_ascii=True)


class SessionStoreError(Exception):
    """The store could not be opened (the message names no session data)."""


class SessionStore:
    """One SQLite database of session state; safe to share between threads (see the module)."""

    def __init__(
        self,
        path: str,
        *,
        clock: Callable[[], float] = time.time,
        busy_timeout_s: float = BUSY_TIMEOUT_S,
    ) -> None:
        """Open (and if needed create) the database. Raises ``SessionStoreError``."""
        self._path = path
        self._clock = clock
        self._lock = threading.Lock()
        self._last_error: str | None = None
        self._errors = 0
        self._closed = False
        memory = path == ":memory:"
        try:
            if not memory:
                _create_private(path)
            self._conn = sqlite3.connect(
                path, timeout=busy_timeout_s, isolation_level=None, check_same_thread=False
            )
        except (OSError, sqlite3.Error) as exc:
            raise SessionStoreError(f"cannot open the session database ({_why(exc)})") from None
        try:
            self._prepare(memory)
        except (OSError, sqlite3.Error, SessionStoreError) as exc:
            self._conn.close()
            if isinstance(exc, SessionStoreError):
                raise
            raise SessionStoreError(f"cannot use the session database ({_why(exc)})") from None

    def _prepare(self, memory: bool) -> None:
        conn = self._conn
        if not memory:
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            if not mode or str(mode[0]).lower() != "wal":
                self._last_error = "the session database is not in WAL mode"
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA trusted_schema=OFF")
        # deleted rows (trimmed, cleaned up or purged task intents) are overwritten, not left in
        # free pages; the database is small, so the extra writes cost nothing that matters
        conn.execute("PRAGMA secure_delete=ON")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1, 2, 3, 4, SCHEMA_VERSION):
            raise SessionStoreError(
                f"the session database has schema version {version}, this boundkeep knows "
                f"{SCHEMA_VERSION}: stop the daemon and delete {os.path.basename(self._path)}*"
            )
        if version != SCHEMA_VERSION:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # read again inside the lock: another process may have created or migrated it
                current = conn.execute("PRAGMA user_version").fetchone()[0]
                if current == 0:
                    for statement in _SCHEMA:
                        conn.execute(statement)
                if current == 1:
                    for statement in _MIGRATE_1_TO_2:
                        conn.execute(statement)
                if current in (1, 2):
                    for statement in _MIGRATE_2_TO_3:
                        conn.execute(statement)
                if current in (1, 2, 3):
                    for statement in _MIGRATE_3_TO_4:
                        conn.execute(statement)
                if current in (1, 2, 3, 4):
                    for statement in _MIGRATE_4_TO_5:
                        conn.execute(statement)
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    @property
    def path(self) -> str:
        return self._path

    @property
    def last_error(self) -> str | None:
        return self._last_error

    @property
    def error_count(self) -> int:
        """How many operations have failed so far (the daemon reports new ones)."""
        return self._errors

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self._conn.close()
                except sqlite3.Error as exc:
                    self._last_error = f"close: {_why(exc)}"

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Hold the lock and an IMMEDIATE transaction; roll back when the body raises."""
        with self._lock:
            if self._closed:
                raise sqlite3.ProgrammingError("the session store is closed")
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def _failed(self, what: str, exc: BaseException) -> None:
        self._last_error = f"{what}: {_why(exc)}"
        self._errors += 1

    # ---------------------------------------------------------------------------- events

    def tool_call(
        self,
        session_id: object,
        tool: object,
        *,
        sources: tuple[str, ...],
        window: int,
        intents: int = 0,
        unknown_inherited: bool = False,
    ) -> SessionFacts:
        """Note one PreToolUse and return the state THIS call is judged in.

        The call's own taint is the state before it: a source call is not tainted by itself. A
        call of a source then marks the session (tainted until the taint step has asked ``window``
        times, ``taint_asked``). The project marks of every session come along (``marks``).
        ``intents`` > 0 also returns that many of the latest task intents. ``unknown_inherited``:
        every install registers SessionStart, so a session not in the store missed it and starts
        as having read untrusted content (revision 9, P-S1).
        """
        sid = usable_session_id(session_id)
        if sid is None:
            return self._unknown_with_marks()
        name = tool if isinstance(tool, str) else ""
        try:
            now = self._clock()
            source = is_taint_source(name, sources)
            with self._transaction() as conn:
                row = conn.execute(
                    "SELECT taint_asks, sources, last_seen FROM sessions WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                if row is None and unknown_inherited:
                    row = (0, _with_source([], NO_SESSION_START_SOURCE), now)
                    conn.execute(
                        "INSERT INTO sessions (session_id, first_seen, last_seen, taint_asks, "
                        "sources) VALUES (?, ?, ?, ?, ?)",
                        (sid, now, now, row[0], row[1]),
                    )
                facts = _with_refusals(_with_marks(_facts(row, window), conn), conn, sid)
                if source:
                    current = _sources_of(row[1]) if row is not None else []
                    conn.execute(
                        "INSERT INTO sessions (session_id, first_seen, last_seen, "
                        "taint_asks, sources) VALUES (?, ?, ?, 0, ?) "
                        "ON CONFLICT (session_id) DO UPDATE SET last_seen = excluded.last_seen, "
                        "taint_asks = 0, sources = excluded.sources",
                        (sid, now, now, _with_source(current, name)),
                    )
                    conn.execute("DELETE FROM pending_asks WHERE session_id = ?", (sid,))
                elif row is not None and now - float(row[2]) >= TOUCH_EVERY_S:
                    conn.execute(
                        "UPDATE sessions SET last_seen = ? WHERE session_id = ?", (now, sid)
                    )
                if intents > 0:
                    facts = _with_intents(facts, conn, sid, intents)
            return facts
        except Exception as exc:  # noqa: BLE001 - unknown state is answered as tainted, never raised
            self._failed("tool call", exc)
            return UNKNOWN

    def _unknown_with_marks(self) -> SessionFacts:
        """No usable session id: the session is unknown (tainted), the marks are still read."""
        try:
            with self._transaction() as conn:
                return _with_marks(UNKNOWN, conn)
        except Exception as exc:  # noqa: BLE001 - the marks stay unknown
            self._failed("read marks", exc)
            return UNKNOWN

    def taint_asked(self, session_id: object, tool_use_id: object = None) -> bool:
        """The taint step turned this call of the session into an ask (revision 7, P-F6). It uses
        up one call of the window only once its tool ran: the PostToolUse of the same
        ``tool_use_id`` (``tool_result``; revision 8, P-R3). An unusable id is not recorded, so
        that ask never counts; beyond ``MAX_PENDING_ASKS`` the oldest are dropped (not counted).
        False when nothing was recorded."""
        sid = usable_session_id(session_id)
        tuid = _usable_tool_use_id(tool_use_id)
        if sid is None or tuid is None:
            return False
        try:
            now = self._clock()
            with self._transaction() as conn:
                last = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM pending_asks WHERE session_id = ?", (sid,)
                ).fetchone()[0]
                conn.execute(
                    "INSERT INTO pending_asks (session_id, tool_use_id, seq, at) "
                    "VALUES (?, ?, ?, ?) ON CONFLICT (session_id, tool_use_id) DO UPDATE SET "
                    "seq = excluded.seq, at = excluded.at",
                    (sid, tuid, last + 1, now),
                )
                conn.execute(
                    "DELETE FROM pending_asks WHERE session_id = ? AND seq <= ?",
                    (sid, last + 1 - MAX_PENDING_ASKS),
                )
            return True
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("taint ask", exc)
            return False

    def llm_refused(
        self,
        session_id: object,
        tool_use_id: object,
        programs: Iterable[str],
        *,
        asked: bool,
    ) -> bool:
        """The LLM audit did not allow this call of the session (spec revision 61, §9.5): its final
        ruling was a deny, or an ask (``asked``) that counts until the PostToolUse of the same
        ``tool_use_id`` shows the user approved it and it ran (``tool_result``). An ask without a
        usable id counts for good. ``programs``: the gray actions' programs (``tool:<name>`` when
        none has one). Past ``MAX_REFUSALS_KEPT`` records one record stands for every program.
        False when nothing was recorded."""
        sid = usable_session_id(session_id)
        if sid is None:
            return False
        tuid = _usable_tool_use_id(tool_use_id) if asked else None
        names = _refusal_programs(programs)
        try:
            now = self._clock()
            with self._transaction() as conn:
                # a row of its own, so that cleanup keeps the records as long as the session
                conn.execute(
                    "INSERT INTO sessions (session_id, first_seen, last_seen, taint_asks, "
                    "sources) VALUES (?, ?, ?, NULL, '[]') "
                    "ON CONFLICT (session_id) DO UPDATE SET last_seen = excluded.last_seen",
                    (sid, now, now),
                )
                count, last = conn.execute(
                    "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM llm_refusals WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                if count >= MAX_REFUSALS_KEPT - 1:
                    # no record of its own any more: one stands for every program, for good
                    every = json.dumps([REFUSED_ALL])
                    there = conn.execute(
                        "SELECT 1 FROM llm_refusals WHERE session_id = ? AND programs = ?",
                        (sid, every),
                    ).fetchone()
                    if there is not None:
                        return True
                    tuid, names = None, every
                conn.execute(
                    "INSERT INTO llm_refusals (session_id, seq, tool_use_id, programs, at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (sid, last + 1, tuid, names, now),
                )
            return True
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("llm refusal", exc)
            return False

    def mark_written(
        self,
        locations: Iterable[str],
        *,
        sources: Iterable[str] = (),
        kinds: Mapping[str, Iterable[str]] | None = None,
    ) -> bool:
        """Mark the places a call of a session that read untrusted content may write to
        (``marks.written_places``; revision 7, P-F1), with the kinds of call per place. Beyond
        ``MAX_MARKS`` places one mark for every place is stored instead of new ones (never dropping
        a mark)."""
        wanted = [
            loc
            for loc in dict.fromkeys(locations)
            if loc == ALL_LOCATIONS or location_key(loc) is not None
        ]
        if not wanted:
            return True
        names = [_source_name(s) for s in sources if isinstance(s, str)][:MAX_SOURCES]
        given = kinds if kinds is not None else {}
        try:
            now = self._clock()
            with self._transaction() as conn:
                count = int(conn.execute("SELECT COUNT(*) FROM project_marks").fetchone()[0])
                known = {
                    loc
                    for loc in wanted
                    if conn.execute(
                        "SELECT 1 FROM project_marks WHERE location = ?", (loc,)
                    ).fetchone()
                }
                new = [loc for loc in wanted if loc not in known]
                if new and count + len(new) > MAX_MARKS:
                    new = [ALL_LOCATIONS]
                for loc in [*known, *new]:
                    row = conn.execute(
                        "SELECT sources, kinds FROM project_marks WHERE location = ?", (loc,)
                    ).fetchone()
                    merged = _sources_of(row[0]) if row is not None else []
                    for name in names:
                        if name not in merged and len(merged) < MAX_SOURCES:
                            merged.append(name)
                    merged_kinds = _sources_of(row[1]) if row is not None else []
                    # the mark for every place stands for the places of this call that did not fit
                    for place in wanted if loc == ALL_LOCATIONS else [loc]:
                        for kind in given.get(place, ()):
                            if kind not in merged_kinds and len(merged_kinds) < MAX_SOURCES:
                                merged_kinds.append(kind)
                    conn.execute(
                        "INSERT INTO project_marks (location, first_marked, last_marked, sources, "
                        "kinds) VALUES (?, ?, ?, ?, ?) ON CONFLICT (location) DO UPDATE SET "
                        "last_marked = excluded.last_marked, sources = excluded.sources, "
                        "kinds = excluded.kinds",
                        (
                            loc,
                            now,
                            now,
                            json.dumps(merged, ensure_ascii=True),
                            json.dumps(merged_kinds, ensure_ascii=True),
                        ),
                    )
            return True
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("mark", exc)
            return False

    def marks(self) -> list[Mark] | None:
        """Every project mark (``boundkeep taint list``, ``doctor``); None when unreadable."""
        try:
            with self._transaction() as conn:
                rows = conn.execute(
                    "SELECT location, first_marked, last_marked, sources, kinds FROM project_marks "
                    "ORDER BY location"
                ).fetchall()
            return [
                Mark(
                    str(r[0]),
                    float(r[1]),
                    float(r[2]),
                    tuple(_sources_of(r[3])),
                    tuple(_sources_of(r[4])),
                )
                for r in rows
            ]
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("read marks", exc)
            return None

    def mark_count(self) -> int | None:
        """How many project marks there are (``ping``); None when unreadable."""
        try:
            with self._transaction() as conn:
                return int(conn.execute("SELECT COUNT(*) FROM project_marks").fetchone()[0])
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("count marks", exc)
            return None

    def clear_marks(self, directory: str | None) -> list[str] | None:
        """Remove the marks at or below ``directory`` (a canonical key), or every mark (None);
        the locations removed, None on failure. The user's ``boundkeep taint clear``."""
        root = location_key(directory) if directory is not None else None
        if directory is not None and root is None:
            return []
        try:
            with self._transaction() as conn:
                rows = conn.execute("SELECT location FROM project_marks").fetchall()
                gone = []
                for (loc,) in rows:
                    key = location_key(str(loc))
                    if root is None or (key is not None and within(key, root)):
                        gone.append(str(loc))
                for loc in gone:
                    conn.execute("DELETE FROM project_marks WHERE location = ?", (loc,))
            return gone
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("clear marks", exc)
            return None

    def tool_result(
        self,
        session_id: object,
        tool: object,
        *,
        sources: tuple[str, ...],
        tool_use_id: object = None,
    ) -> bool:
        """A PostToolUse: a source's result marks the session again (the window restarts now);
        the result of an ask of the taint step (``taint_asked`` with this ``tool_use_id``) uses up
        one call of the window: the user approved it and the tool ran (revision 8, P-R3). An ask
        of the LLM audit with this ``tool_use_id`` (``llm_refused``) was approved and ran: it is
        not a refusal (revision 61)."""
        sid = usable_session_id(session_id)
        name = tool if isinstance(tool, str) else ""
        if sid is None:
            return False
        source = is_taint_source(name, sources)
        done = self._mark_source(sid, name, "tool result") if source else True
        tuid = _usable_tool_use_id(tool_use_id)
        if tuid is None:
            return done
        try:
            with self._transaction() as conn:
                conn.execute(
                    "DELETE FROM llm_refusals WHERE session_id = ? AND tool_use_id = ?",
                    (sid, tuid),
                )
                # a source's result has just cleared the waiting asks: nothing to count
                gone = (
                    0
                    if source
                    else conn.execute(
                        "DELETE FROM pending_asks WHERE session_id = ? AND tool_use_id = ?",
                        (sid, tuid),
                    ).rowcount
                )
                if gone:
                    conn.execute(
                        "UPDATE sessions SET taint_asks = taint_asks + 1 WHERE session_id = ? "
                        "AND taint_asks IS NOT NULL AND taint_asks < ?",
                        (sid, COUNT_CAP),
                    )
            return done
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("tool result", exc)
            return False

    def session_start(self, session_id: object, source: object) -> bool:
        """A SessionStart (revision 8, P-R9). A session whose context is not fresh (any
        ``source`` but ``startup`` and ``clear``: resume, compact, fork, a value we do not know)
        and that the store has never seen starts as having read untrusted content: a fork has a
        new id and names no parent (docs/hook-behavior.md), and a resume after cleanup has lost
        its row. A session the store knows keeps its state, so a fresh one (``startup``,
        ``clear``) is recorded as clean: its later resumes and compactions are then known. Only a
        session that a PreToolUse or a prompt took for one that missed its SessionStart
        (``NO_SESSION_START_SOURCE`` and nothing else) becomes clean again here: the host had not
        waited for the hook (revision 9, P-S1)."""
        sid = usable_session_id(session_id)
        if sid is None:
            return False
        missed = _with_source([], NO_SESSION_START_SOURCE)
        fresh = isinstance(source, str) and source in FRESH_SESSION_SOURCES
        if fresh:
            asks, sources = None, "[]"
        else:
            # never NO_SESSION_START_SOURCE: this session did not miss the hook
            told = source if isinstance(source, str) and source != "unknown" else ""
            asks, sources = 0, _with_source([], INHERITED_PREFIX + (told or "no-source"))
        try:
            now = self._clock()
            with self._transaction() as conn:
                conn.execute(
                    "INSERT INTO sessions (session_id, first_seen, last_seen, taint_asks, "
                    "sources) VALUES (?, ?, ?, ?, ?) ON CONFLICT (session_id) DO NOTHING",
                    (sid, now, now, asks, sources),
                )
                if fresh:
                    conn.execute(
                        "UPDATE sessions SET taint_asks = NULL, sources = '[]' "
                        "WHERE session_id = ? AND sources = ?",
                        (sid, missed),
                    )
            return True
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("session start", exc)
            return False

    def source_seen(self, session_id: object, name: str) -> bool:
        """A call that is a source by what it does rather than by its tool name (a shell call that
        reads remote text, ``shell-network:<program>``; revision 8, P-R5) marks the session as a
        source call does: read untrusted content, the window starts again."""
        sid = usable_session_id(session_id)
        if sid is None:
            return False
        return self._mark_source(sid, name, "source")

    def every_session_read(self, name: str) -> bool:
        """Every session of the store counts as having read untrusted content, from the source
        ``name``: calls were missed, and it is not known of which session (revision 76)."""
        try:
            now = self._clock()
            with self._transaction() as conn:
                rows = conn.execute("SELECT session_id, sources FROM sessions").fetchall()
                for sid, sources in rows:
                    conn.execute(
                        "UPDATE sessions SET last_seen = ?, taint_asks = 0, sources = ? "
                        "WHERE session_id = ?",
                        (now, _with_source(_sources_of(sources), name), sid),
                    )
                conn.execute("DELETE FROM pending_asks")
            return True
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("missed calls", exc)
            return False

    def _mark_source(self, sid: str, name: str, what: str) -> bool:
        try:
            now = self._clock()
            with self._transaction() as conn:
                row = conn.execute(
                    "SELECT sources FROM sessions WHERE session_id = ?", (sid,)
                ).fetchone()
                current = _sources_of(row[0]) if row is not None else []
                conn.execute(
                    "INSERT INTO sessions (session_id, first_seen, last_seen, taint_asks, "
                    "sources) VALUES (?, ?, ?, 0, ?) ON CONFLICT (session_id) DO UPDATE SET "
                    "last_seen = excluded.last_seen, taint_asks = 0, "
                    "sources = excluded.sources",
                    (sid, now, now, _with_source(current, name)),
                )
                # the window starts again: asks from before the new source no longer count
                conn.execute("DELETE FROM pending_asks WHERE session_id = ?", (sid,))
            return True
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed(what, exc)
            return False

    def add_prompt(
        self, session_id: object, text: str, *, keep: int, unknown_inherited: bool = False
    ) -> bool:
        """Store one task intent (already extracted) and keep only the latest ``keep``. A session
        not in the store gets a row here: ``unknown_inherited`` as in ``tool_call``."""
        sid = usable_session_id(session_id)
        if sid is None or not isinstance(text, str) or not text:
            return False
        keep = max(1, min(keep, MAX_PROMPTS_KEPT))
        asks, sources = (
            (0, _with_source([], NO_SESSION_START_SOURCE))
            if unknown_inherited
            else (
                None,
                "[]",
            )
        )
        try:
            now = self._clock()
            with self._transaction() as conn:
                conn.execute(
                    "INSERT INTO sessions (session_id, first_seen, last_seen, taint_asks, "
                    "sources) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT (session_id) DO UPDATE SET last_seen = excluded.last_seen",
                    (sid, now, now, asks, sources),
                )
                last = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM prompts WHERE session_id = ?", (sid,)
                ).fetchone()[0]
                conn.execute(
                    "INSERT INTO prompts (session_id, seq, at, text) VALUES (?, ?, ?, ?)",
                    (sid, last + 1, now, text[:MAX_PROMPT_CHARS]),
                )
                conn.execute(
                    "DELETE FROM prompts WHERE session_id = ? AND seq <= ?",
                    (sid, last + 1 - keep),
                )
            return True
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("prompt", exc)
            return False

    # ---------------------------------------------------------------------------- reading

    def facts(self, session_id: object, *, window: int, intents: int = 0) -> SessionFacts:
        """The state a new call of a non-source tool would be judged in, without counting it."""
        sid = usable_session_id(session_id)
        if sid is None:
            return self._unknown_with_marks()
        try:
            with self._transaction() as conn:
                row = conn.execute(
                    "SELECT taint_asks, sources, last_seen FROM sessions WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                facts = _with_refusals(_with_marks(_facts(row, window), conn), conn, sid)
                if intents > 0:
                    facts = _with_intents(facts, conn, sid, intents)
            return facts
        except Exception as exc:  # noqa: BLE001 - unknown state is answered as tainted
            self._failed("read", exc)
            return UNKNOWN

    def session_count(self) -> int | None:
        try:
            with self._transaction() as conn:
                return int(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("count", exc)
            return None

    # ---------------------------------------------------------------------------- upkeep

    def cleanup(
        self, *, retention_s: float = RETENTION_S, max_sessions: int = MAX_SESSIONS
    ) -> int | None:
        """Delete idle sessions (and the oldest beyond ``max_sessions``); the number deleted."""
        try:
            cutoff = self._clock() - retention_s
            with self._transaction() as conn:
                gone = conn.execute("DELETE FROM sessions WHERE last_seen < ?", (cutoff,)).rowcount
                count = int(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
                if count > max_sessions:
                    gone += conn.execute(
                        "DELETE FROM sessions WHERE session_id IN (SELECT session_id FROM "
                        "sessions ORDER BY last_seen ASC, session_id ASC LIMIT ?)",
                        (count - max_sessions,),
                    ).rowcount
                conn.execute(
                    "DELETE FROM prompts WHERE session_id NOT IN (SELECT session_id FROM sessions)"
                )
                conn.execute(
                    "DELETE FROM pending_asks WHERE at < ? OR session_id NOT IN "
                    "(SELECT session_id FROM sessions)",
                    (cutoff,),
                )
                # with their session only (llm_refused gives the session a row and refreshes it)
                conn.execute(
                    "DELETE FROM llm_refusals WHERE session_id NOT IN "
                    "(SELECT session_id FROM sessions)"
                )
            return gone
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("cleanup", exc)
            return None

    def purge_prompts(self) -> int | None:
        """Delete every stored task intent (``boundkeep log --purge``); taint marks stay.

        With ``secure_delete`` the freed pages are zeroed; the checkpoint then copies them into the
        database and truncates the WAL, whose older frames still held the text (fully only when no
        other connection, such as a running daemon, is reading at that moment; the daemon's own
        checkpoints overwrite those frames later).
        """
        try:
            with self._transaction() as conn:
                removed = conn.execute("DELETE FROM prompts").rowcount
            with self._lock:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            return removed
        except Exception as exc:  # noqa: BLE001 - reported through last_error
            self._failed("purge", exc)
            return None


class UnavailableStore:
    """Stands in for a store that could not be opened: every call is judged in an unknown state
    (tainted, fail closed) and nothing is written."""

    path: str | None = None

    def __init__(self, reason: str) -> None:
        self.reason = reason

    @property
    def last_error(self) -> str | None:
        return self.reason

    @property
    def error_count(self) -> int:
        return 0

    def tool_call(
        self,
        session_id: object,
        tool: object,
        *,
        sources: tuple[str, ...],
        window: int,
        intents: int = 0,
        unknown_inherited: bool = False,
    ) -> SessionFacts:
        return UNKNOWN

    def tool_result(
        self,
        session_id: object,
        tool: object,
        *,
        sources: tuple[str, ...],
        tool_use_id: object = None,
    ) -> bool:
        return False

    def source_seen(self, session_id: object, name: str) -> bool:
        return False

    def every_session_read(self, name: str) -> bool:
        return False

    def session_start(self, session_id: object, source: object) -> bool:
        return False

    def taint_asked(self, session_id: object, tool_use_id: object = None) -> bool:
        return False

    def llm_refused(
        self,
        session_id: object,
        tool_use_id: object,
        programs: Iterable[str],
        *,
        asked: bool,
    ) -> bool:
        return False

    def mark_written(
        self,
        locations: Iterable[str],
        *,
        sources: Iterable[str] = (),
        kinds: Mapping[str, Iterable[str]] | None = None,
    ) -> bool:
        return False

    def marks(self) -> list[Mark] | None:
        return None

    def mark_count(self) -> int | None:
        return None

    def clear_marks(self, directory: str | None) -> list[str] | None:
        return None

    def add_prompt(
        self, session_id: object, text: str, *, keep: int, unknown_inherited: bool = False
    ) -> bool:
        return False

    def cleanup(
        self, *, retention_s: float = RETENTION_S, max_sessions: int = MAX_SESSIONS
    ) -> int | None:
        return None

    def purge_prompts(self) -> int | None:
        return None

    def session_count(self) -> int | None:
        return None

    def close(self) -> None:
        return None


def open_store(path: str) -> SessionStore | UnavailableStore:
    """The store at ``path``, or a stand-in that says why it could not be opened. Never raises."""
    try:
        return SessionStore(path)
    except SessionStoreError as exc:
        return UnavailableStore(str(exc))
    except Exception as exc:  # noqa: BLE001 - the daemon must start; the stand-in fails closed
        return UnavailableStore(f"cannot open the session database ({type(exc).__name__})")


def _facts(row: tuple[object, ...] | None, window: int) -> SessionFacts:
    if row is None or row[0] is None:
        sources = tuple(_sources_of(row[1])) if row is not None else ()
        return SessionFacts(known=True, tainted=False, read_untrusted=False, sources=sources)
    count = row[0]
    if isinstance(count, bool) or not isinstance(count, int):
        return UNKNOWN
    asks = max(0, min(count, COUNT_CAP))
    return SessionFacts(
        known=True,
        tainted=asks < window,
        read_untrusted=True,
        sources=tuple(_sources_of(row[1])),
        taint_asks=asks,
    )


def _with_marks(facts: SessionFacts, conn: sqlite3.Connection) -> SessionFacts:
    """``facts`` with the project marks of every session (at most ``MAX_MARKS`` + 1 rows)."""
    rows = conn.execute(
        "SELECT location FROM project_marks ORDER BY location LIMIT ?", (MAX_MARKS + 1,)
    ).fetchall()
    marks = tuple(str(r[0]) for r in rows if isinstance(r[0], str))
    return replace(facts, marks=marks, marks_known=True)


def _refusal_programs(programs: Iterable[str]) -> str:
    """At most ``MAX_REFUSAL_PROGRAMS`` printable names as JSON; none at all stands for every
    program (the pipeline always names one: a record that names nothing must not match nothing)."""
    out: dict[str, None] = {}
    for program in programs:
        if not isinstance(program, str) or not program:
            continue
        name = "".join(ch if ch.isprintable() else "?" for ch in program[:MAX_PROGRAM_CHARS])
        out[name] = None
        if len(out) >= MAX_REFUSAL_PROGRAMS:
            break
    return json.dumps(list(out) or [REFUSED_ALL], ensure_ascii=True)


def _with_refusals(facts: SessionFacts, conn: sqlite3.Connection, sid: str) -> SessionFacts:
    """``facts`` with the calls of session ``sid`` the LLM audit did not allow (revision 61). A
    record that cannot be read stands for every program (fail closed)."""
    rows = conn.execute(
        "SELECT programs FROM llm_refusals WHERE session_id = ? ORDER BY seq LIMIT ?",
        (sid, MAX_REFUSALS_KEPT + 1),
    ).fetchall()
    refused: dict[str, None] = {}
    for (raw,) in rows:
        try:
            names = json.loads(raw) if isinstance(raw, str) else None
        except ValueError:
            names = None
        if not isinstance(names, list) or not names:
            names = [REFUSED_ALL]
        for name in names:
            refused[name if isinstance(name, str) and name else REFUSED_ALL] = None
    return replace(facts, refused=tuple(refused), refusals=len(rows))


def _with_intents(
    facts: SessionFacts, conn: sqlite3.Connection, sid: str, keep: int
) -> SessionFacts:
    rows = conn.execute(
        "SELECT text FROM prompts WHERE session_id = ? ORDER BY seq DESC LIMIT ?",
        (sid, max(1, min(keep, MAX_PROMPTS_KEPT))),
    ).fetchall()
    texts = tuple(str(r[0]) for r in reversed(rows) if isinstance(r[0], str))
    return replace(facts, intents=texts)


def _create_private(path: str) -> None:
    """Create the database file private to the user before SQLite opens it (0600 on POSIX; on
    Windows it inherits the private ACL of the boundkeep home). SQLite gives the -wal and -shm
    files the database file's permissions."""
    if os.path.exists(path):
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        return
    os.close(fd)
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def _why(exc: BaseException) -> str:
    """A short description of a database error: its type and SQLite's own message (no data)."""
    message = str(exc)[:120] if isinstance(exc, (sqlite3.Error, OSError)) else ""
    return f"{type(exc).__name__}: {message}" if message else type(exc).__name__
