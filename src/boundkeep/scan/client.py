"""The daemon's side of the content scan (spec §7, §10 and §11 "内容扫描", revisions 78 to 81).

One thread of its own does everything that takes time: the cheap check at the start, loading the
model when the first document comes, one document after the other, and ending the child after ten
idle minutes. ``submit`` only queues, so no hook and no decision ever waits for a scan.

"Is there work" and "it is time to end the child" are answered in one place (``_next``) under one
lock, and only this thread ends a child on its own account: a document that comes in later waits in
the queue until the old child is gone and is then given to a new one. Nothing is handed to a child
that is being ended, and there is never more than one.

While a call is judged (``judging``) the child stands still, whatever it is doing; see ``pause``.
The limits go by the clock all the same. A step that runs out of time while the child stood still
for most of it is nobody's failure (``PAUSED``): nothing is counted against the scanner, and what
waits in the queue goes on waiting (revision 81, review S-1 of M8).

What the child says is checked like the answer of a stranger (``read_answer``): numbers in their
ranges or a code of a fixed list. Its words never reach a log or a question.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import signal
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from boundkeep.policy.schema import ContentScan
from boundkeep.scan import winmem
from boundkeep.scan.document import (
    FOUND,
    NOT_SCANNED,
    NOTHING_FOUND,
    PAUSED,
    Document,
    Outcome,
    lines_of,
)
from boundkeep.scan.pause import Group, Pause

MB: Final = 1024 * 1024
WORKER: Final = os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.py")

MAX_QUEUED: Final = 32
MAX_QUEUED_CHARS: Final = 2_000_000
MAX_CACHED: Final = 256
MAX_ANSWER_BYTES: Final = 4096
MAX_UNREAD: Final = 1  # lines of the child nobody has read yet: it answers when it is asked
THREADS: Final = 4
MAX_FAILURES: Final = 5  # in a row; then only one try a minute
_CREATE_NO_WINDOW: Final = 0x08000000

# Measured (docs/m8-plan.md 6.1, Windows 11, i7-13700H): loading takes 798 MB of commit with int8
# and 2045 MB with fp32. ``NEEDS``: that plus 500 MB must be free before a child is started.
# ``LIMITS``: what the child may use.
NEEDS: Final[Mapping[str, int]] = {"int8": 1300 * MB, "fp32": 2600 * MB}
LIMITS: Final[Mapping[str, int]] = {"int8": 1000 * MB, "fp32": 2300 * MB}
CHECK_LIMIT: Final = 512 * MB

_ENV_KEYS: Final = (
    "SystemRoot",
    "SystemDrive",
    "windir",
    "TEMP",
    "TMP",
    # where the cache of Hugging Face is
    "USERPROFILE" if os.name == "nt" else "HOME",
    "HF_HOME",
    "HF_HUB_CACHE",
    "HUGGINGFACE_HUB_CACHE",
    "XDG_CACHE_HOME",
)
_ENV_FIXED: Final = {
    "HF_HUB_OFFLINE": "1",
    "HF_HUB_DISABLE_IMPLICIT_TOKEN": "1",
    "HF_HUB_DISABLE_TELEMETRY": "1",
    "OPENBLAS_NUM_THREADS": "1",  # numpy's library reserves 610 MB for threads nobody uses
}
MODEL_DIR_VARIABLE: Final = "IPISCAN_MODEL_DIR"

_CHILD_ERRORS: Final = frozenset(
    {
        "not-installed",
        "wrong-version",
        "model-missing",
        "model-error",
        "out-of-memory",
        "timeout",
        "input",
    }
)
# What ``ping`` may say after ``unavailable:``.
UNAVAILABLE: Final = (
    "not-installed",
    "wrong-version",
    "model-missing",
    "model-error",
    "memory-limit",
    "worker-exited",
    "bad-answer",
    "timeout",
    "load-timeout",
)


@dataclass(frozen=True)
class Times:
    """Seconds; tests use shorter ones."""

    idle: float = 600.0
    # Measured (i7-13700H): the longest text one ``Read`` brings takes 43 s with int8 and 74 s with
    # fp32, loading at most 6 s and 4.4 s. The time the child stands still counts too.
    document: float = 180.0  # ipiscan's own limit, looked at between two chunks
    grace: float = 30.0  # on top of it, then the child is ended
    load: float = 60.0
    check: float = 60.0
    retry: float = 60.0  # between two tries while it is unavailable
    backoff: float = 0.5  # after a failure; doubles
    backoff_most: float = 30.0


@dataclass(frozen=True)
class Answer:
    score: float
    start: int
    end: int
    chunks: int
    ms: int


@dataclass(frozen=True)
class Loaded:
    version: tuple[int, int, int]


class _NotScanned(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Gone(Exception):
    """The child ended (or was ended) before it answered."""


class _Late(Exception):
    pass


class _Bad(Exception):
    """An answer that is none."""


def child_env(environ: Mapping[str, str], settings: ContentScan) -> dict[str, str]:
    """A list, not the daemon's environment: no key of an LLM and no token gets there."""
    env = {key: environ[key] for key in _ENV_KEYS if environ.get(key)}
    if settings.model_dir is None and environ.get(MODEL_DIR_VARIABLE):
        env[MODEL_DIR_VARIABLE] = environ[MODEL_DIR_VARIABLE]
    return env | _ENV_FIXED


def _count(value: object, least: int = 0, most: int = 2**53) -> int:
    if type(value) is not int or not least <= value <= most:
        raise _Bad
    return value


def read_answer(line: bytes, n: int, size: int) -> Answer | Loaded | str:
    """The answer to request ``n`` about a text of ``size`` characters: a result, "loaded"
    (``n`` 0), or an error code of the list. Raises ``_Bad`` for anything else."""
    if len(line) > MAX_ANSWER_BYTES or not line.endswith(b"\n"):
        raise _Bad
    try:
        said = json.loads(line.decode("ascii"))
    except (ValueError, RecursionError):
        raise _Bad from None
    if not isinstance(said, dict) or type(said.get("n")) is not int or said["n"] != n:
        raise _Bad
    keys = set(said)
    if keys == {"n", "error"}:
        if not isinstance(said["error"], str) or said["error"] not in _CHILD_ERRORS:
            raise _Bad
        return str(said["error"])
    if n == 0:
        version = said.get("version")
        if keys != {"n", "version", "ms"} or not isinstance(version, list) or len(version) != 3:
            raise _Bad
        _count(said["ms"])
        first, second, third = (_count(part, 0, 9999) for part in version)
        return Loaded((first, second, third))
    if keys != {"n", "score", "start", "end", "chunks", "ms"}:
        raise _Bad
    score = said["score"]
    if type(score) not in (int, float) or not (math.isfinite(score) and 0 <= score <= 1):
        raise _Bad
    end = _count(said["end"], 0, size)
    return Answer(
        float(score),
        _count(said["start"], 0, end),
        end,
        _count(said["chunks"], 1),
        _count(said["ms"]),
    )


class _Child:
    """One process of ``worker.py`` with its limits. ``kill`` may be called by any thread; the
    rest belongs to the scanner's own.

    On Windows it is started suspended and runs only once it is in the job: whatever it starts is
    in there too. The ``python.exe`` of a virtual environment starts the real interpreter, and
    that one cannot be put into the job afterwards (review MS-2 of M8)."""

    def __init__(
        self,
        mode: str,
        settings: ContentScan,
        *,
        limit: int,
        env: Mapping[str, str],
        cwd: str,
        worker: str,
        cond: threading.Condition,
        pause: Pause,
    ) -> None:
        self.settings = settings
        self.lines: deque[bytes] = deque()
        self.ended = False
        self.talked = False  # it wrote more than it was asked for, and was ended for that
        self.why = ""  # set by whoever ends it for a reason of their own
        self.asked = 0
        self._cond, self._pause = cond, pause
        self._mutex = threading.Lock()
        self._closed = False
        self._job = winmem.LimitedJob(limit) if sys.platform == "win32" else None
        extra: dict[str, Any] = (
            {"creationflags": _CREATE_NO_WINDOW | winmem.CREATE_SUSPENDED}
            if sys.platform == "win32"
            else {"start_new_session": True}
        )
        try:
            self._proc = subprocess.Popen(  # noqa: S603 - our interpreter, our file, no shell
                [sys.executable, "-I", worker, mode],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=dict(env),
                cwd=cwd,
                **extra,
            )
        except BaseException:
            if self._job is not None:
                self._job.close()
            raise
        try:
            if self._job is not None:
                self._job.add(self._proc.pid)
                winmem.resume(self._proc.pid)
        except OSError:
            self.finish()
            raise
        threading.Thread(target=self._read, name="boundkeep-scan-read", daemon=True).start()

    def met(self, pid: int) -> None:
        """The interpreter says its own number: it may not be the process that was started. It is
        only looked for in the job, and from now on it stands still while a call is judged. Raises
        ``OSError`` when there is no such process."""
        if self._job is None:
            self._pause.attach(Group(self._proc.pid, self._collected), self.kill)
            return
        found = self._job.interpreter(pid)
        if found is None:
            raise _Bad  # a process of somebody else (review MS-7)
        self._pause.attach(found, self.kill)

    def _collected(self) -> bool:
        """POSIX: it has ended and the system has been asked how. From then on its number may
        belong to somebody else, so nothing is sent there any more."""
        return self._proc.returncode is not None

    def _read(self) -> None:
        source = self._proc.stdout
        assert source is not None
        whole = True
        while whole:
            try:
                line = source.readline(MAX_ANSWER_BYTES + 1)
            except (OSError, ValueError):
                line = b""
            whole = line.endswith(b"\n")
            with self._cond:
                if line and len(self.lines) >= MAX_UNREAD:
                    self.talked, whole = True, False  # and not read any further
                elif line:
                    self.lines.append(line)
                if not whole:
                    self.ended = True
                self._cond.notify_all()
        if self.talked:
            self.kill()
            # POSIX keeps an entry of it until somebody asks: the next document may be long in
            # coming.
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._proc.wait(10)

    def send(self, value: Mapping[str, Any]) -> None:
        pipe = self._proc.stdin
        assert pipe is not None
        try:
            pipe.write((json.dumps(value) + "\n").encode("ascii"))
            pipe.flush()
        except (OSError, ValueError):
            raise _Gone from None

    def kill(self, why: str = "") -> None:
        """End the whole of it at once: with a virtual environment there are two processes."""
        with self._mutex:
            if self._closed:
                return
            self.why = self.why or why
            if self._job is not None:
                self._job.terminate()
            elif not self._collected():
                killpg = getattr(os, "killpg", None)
                if killpg is not None:
                    with contextlib.suppress(OSError):
                        killpg(self._proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            with contextlib.suppress(OSError):
                self._proc.kill()

    def finish(self) -> None:
        """End it and wait until it is gone, so that its memory is free again."""
        self.kill()
        self._pause.detach()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._proc.wait(10)
        with self._mutex:
            self._closed = True
            if self._job is not None:
                self._job.wait_empty(10)
                self._job.close()
            for pipe in (self._proc.stdin, self._proc.stdout):
                with contextlib.suppress(OSError, ValueError):
                    if pipe is not None:
                        pipe.close()


class ContentScanner:
    """``report`` gets every document with its outcome, on the scanner's thread or, for one that
    is refused at once, on the caller's. It must not raise; if it does, that is dropped."""

    def __init__(
        self,
        home: str,
        report: Callable[[Document, Outcome], None],
        *,
        environ: Mapping[str, str] | None = None,
        worker: str = WORKER,
        times: Times | None = None,
        free_commit: Callable[[], int | None] = winmem.free_commit,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._home = home
        self._report = report
        self._environ = os.environ if environ is None else environ
        self._worker = worker
        self._times = times or Times()
        self._free_commit = free_commit
        self._clock = clock
        self._cond = threading.Condition()
        self._pause = Pause(clock=clock)
        self._thread: threading.Thread | None = None
        self._closed = False
        self._settings: ContentScan | None = None  # None: turned off
        self._queue: deque[Document] = deque()
        self._dropped: deque[tuple[Document, str]] = deque()
        self._child: _Child | None = None
        self._ready = False  # the child has loaded the model
        self._check_wanted = False
        self._check_at = 0.0  # not before: a check that was held up is tried again later
        self._checking = False
        self._code = ""  # why it is unavailable
        self._retry_at = 0.0
        self._failures = 0
        self._start_at = 0.0
        self._rest_at = 0.0
        self._version: tuple[int, int, int] | None = None
        self._cache: OrderedDict[str, Answer] = OrderedDict()

    # -- called by the daemon ----------------------------------------------------------------

    @property
    def enabled(self) -> bool:
        return self._settings is not None

    def judging(self) -> contextlib.AbstractContextManager[None]:
        """Around the part of a decision that this computer makes: the scan stands still
        meanwhile. Never raises, never waits for the scan."""
        return self._pause.judging() if self.enabled else contextlib.nullcontext()

    def configure(self, settings: ContentScan) -> None:
        """The policy's ``content_scan``, whenever a policy was loaded. Never waits."""
        wanted = settings if settings.enabled else None
        with self._cond:
            before = self._settings
            if wanted == before or self._closed:
                return
            self._settings = wanted
            if wanted is None:
                self._drop_queue("turned-off")
                self._forget()
                if self._child is not None:
                    self._child.kill("turned-off")
            elif before is None or _model(before) != _model(wanted):
                self._forget()  # another model: another score
                self._check_wanted = True
            if self._thread is None and wanted is not None:
                self._thread = threading.Thread(
                    target=self._work, name="boundkeep-scan", daemon=True
                )
                self._thread.start()
            self._cond.notify_all()

    def submit(self, document: Document) -> None:
        """Queue a document, or report at once why it is not scanned."""
        reason = document.problem
        if not reason:
            with self._cond:
                if self._settings is None or self._closed:
                    return
                waiting = sum(len(one.text) for one in self._queue)
                if (
                    len(self._queue) < MAX_QUEUED
                    and waiting + len(document.text) <= MAX_QUEUED_CHARS
                ):
                    self._queue.append(document)
                    self._cond.notify_all()
                    return
            reason = "queue-full"
        self._tell(document, Outcome(NOT_SCANNED, reason))

    def status(self) -> str:
        with self._cond:
            if self._settings is None:
                return "off"
            if self._code:
                return f"unavailable:{self._code}"
            if self._child is not None and not self._checking:
                return "running" if self._ready else "loading"
            return "checking" if self._checking or self._check_wanted else "idle"

    def close(self, timeout_s: float = 10.0) -> None:
        """End the child; what was waiting is reported as ``stopped``."""
        with self._cond:
            self._closed = True
            self._drop_queue("stopped")
            if self._child is not None:
                self._child.kill("stopped")
            thread = self._thread
            self._cond.notify_all()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout_s)

    # -- under the lock ----------------------------------------------------------------------

    def _drop_queue(self, reason: str) -> None:
        while self._queue:
            self._dropped.append((self._queue.popleft(), reason))

    def _forget(self) -> None:
        self._cache.clear()
        self._version = None
        self._code, self._retry_at, self._failures, self._start_at = "", 0.0, 0, 0.0
        self._check_wanted, self._check_at = False, 0.0

    def _next(self) -> tuple[str, Any]:
        """What to do now; waits until there is something."""
        with self._cond:
            while True:
                if self._dropped:
                    return "drop", self._dropped.popleft()
                child = self._child
                if self._closed:
                    return "close", None
                if child is not None and (
                    self._settings is None or _model(child.settings) != _model(self._settings)
                ):
                    return "end", None
                now = self._clock()
                if self._check_wanted and self._check_at <= now:
                    self._check_wanted, self._checking = False, True
                    return "check", self._settings
                waits = [self._check_at] if self._check_wanted else []
                if self._queue:
                    # after a failure the next child waits a little, and the documents with it
                    start = now if child is not None or self._code else self._start_at
                    if start <= now:
                        return "scan", self._queue.popleft()
                    waits.append(start)
                elif child is not None:
                    if self._rest_at <= now:
                        return "end", None
                    waits.append(self._rest_at)
                self._cond.wait(min(waits) - now if waits else None)

    # -- the scanner's thread ----------------------------------------------------------------

    def _work(self) -> None:
        while True:
            step, what = self._next()
            try:
                if step == "drop":
                    self._tell(what[0], Outcome(NOT_SCANNED, what[1]))
                elif step == "scan":
                    self._scan(what)
                elif step == "check":
                    self._check(what)
                else:
                    self._end_child()
                    if step == "close":
                        return
            except Exception:  # noqa: BLE001 - one step went wrong; the next one is another
                with contextlib.suppress(Exception):
                    self._end_child()
            del what  # the text of a document is not kept until the next one comes

    def _tell(self, document: Document, outcome: Outcome) -> None:
        with contextlib.suppress(Exception):
            self._report(document, outcome)

    def _scan(self, document: Document) -> None:
        digest = hashlib.sha256(document.text.encode("utf-8")).hexdigest()
        with self._cond:
            settings = self._settings
            found = self._cache.get(digest)
            if found is not None:
                self._cache.move_to_end(digest)
        cached = found is not None
        not_paused, stood_ms = "", 0
        if found is None:
            self._pause.problem()  # what was before is not this document's
            held = self._pause.held_s()
            try:
                found = self._ask(document.text)
            except _NotScanned as failed:
                outcome = Outcome(
                    NOT_SCANNED,
                    failed.reason,
                    digest,
                    not_paused=self._pause.problem(),
                    paused_ms=self._stood_ms(held),
                )
                self._tell(document, outcome)
                return
            except Exception:
                self._tell(document, Outcome(NOT_SCANNED, "worker-exited", digest))
                raise
            not_paused, stood_ms = self._pause.problem(), self._stood_ms(held)
            with self._cond:
                child = self._child
                if (
                    child is not None
                    and self._settings is not None
                    and _model(child.settings) == _model(self._settings)
                ):
                    self._cache[digest] = found
                    while len(self._cache) > MAX_CACHED:
                        self._cache.popitem(last=False)
                settings = self._settings or child_settings(child, settings)
        if settings is None:
            self._tell(document, Outcome(NOT_SCANNED, "turned-off", digest))
            return
        self._tell(
            document,
            Outcome(
                FOUND if found.score > settings.threshold else NOTHING_FOUND,
                digest=digest,
                score=found.score,
                lines=lines_of(document, found.start, found.end),
                chunks=found.chunks,
                ms=0 if cached else found.ms,
                cached=cached,
                not_paused=not_paused,
                paused_ms=stood_ms,
            ),
        )

    def _stood_ms(self, held: float) -> int:
        return int((self._pause.held_s() - held) * 1000)

    def _stood_still(self, began: float, held: float) -> bool:
        """Did the scan stand still, for decisions, for half of the time since ``began`` or more?
        ``held``: what ``held_s`` said then."""
        took = self._clock() - began
        return took > 0 and (self._pause.held_s() - held) * 2 >= took

    def _held_up(self, began: float, held: float) -> bool:
        """A step ran out of time. Was that because calls were judged for most of it? Then it is
        nobody's failure (review S-1 of M8): the child is ended all the same, because it would
        answer when nobody listens any more, but nothing is counted against the scanner and
        what waits in the queue stays there."""
        with self._cond:
            child = self._child
        if (child is not None and child.why) or not self._stood_still(began, held):
            return False
        self._end_child()
        return True

    def _ask(self, text: str) -> Answer:
        child = self._ready_child()
        child.asked += 1
        began, held = self._clock(), self._pause.held_s()
        try:
            said = self._exchange(
                child,
                {"n": child.asked, "text": text},
                child.asked,
                len(text),
                self._times.document + self._times.grace,
            )
        except _Late:
            if self._held_up(began, held):
                raise _NotScanned(PAUSED) from None
            raise self._failed(child, "timeout") from None
        except _Gone:
            raise self._failed(child, "worker-exited") from None
        except _Bad:
            raise self._failed(child, "bad-answer") from None
        if isinstance(said, Answer) or said in ("timeout", "input"):
            with self._cond:
                self._failures, self._code = 0, ""
                self._rest_at = self._clock() + self._times.idle
        if isinstance(said, Answer):
            return said
        if said == "timeout":  # the child's own clock went on while it stood still
            raise _NotScanned(PAUSED if self._stood_still(began, held) else "timeout")
        if said == "input":
            raise _NotScanned("no-text")
        raise self._refused(child, str(said))

    def _ready_child(self) -> _Child:
        with self._cond:
            child, settings = self._child, self._settings
            code = self._code if self._clock() < self._retry_at else ""
        if child is not None:
            if child.talked:
                raise self._failed(child, "bad-answer")
            if not child.ended:
                return child
            self._end_child()  # it went away while nobody asked it anything
        if settings is None:
            raise _NotScanned("stopped" if self._closed else "turned-off")
        if code:
            raise _NotScanned(code)
        if not self._memory_for(settings):
            raise _NotScanned("low-memory")
        limit = LIMITS[settings.variant]
        began, held = self._clock(), self._pause.held_s()
        try:
            child = self._start("scan", settings, limit)
            said = self._configure_child(child, self._times.load)
        except _Late:
            if self._held_up(began, held):
                raise _NotScanned(PAUSED) from None
            self._drop_waiting("load-timeout")
            raise self._failed(self._child, "load-timeout") from None
        except (_Gone, OSError):
            raise self._failed(self._child, "worker-exited") from None
        except _Bad:
            raise self._failed(self._child, "bad-answer") from None
        if not isinstance(said, Loaded):
            raise self._refused(child, str(said))
        self._loaded(said)
        with self._cond:
            self._ready, self._code = True, ""
            self._rest_at = self._clock() + self._times.idle
            if self._check_at:  # a check that was held up: loading has answered what it asks
                self._check_wanted, self._check_at = False, 0.0
        return child

    def _memory_for(self, settings: ContentScan) -> bool:
        free = self._free_commit()
        return free is None or free >= NEEDS[settings.variant]

    def _loaded(self, said: Loaded) -> None:
        with self._cond:
            if self._version is not None and self._version != said.version:
                self._cache.clear()
            self._version = said.version

    def _start(self, mode: str, settings: ContentScan, limit: int) -> _Child:
        child = _Child(
            mode,
            settings,
            limit=limit,
            env=child_env(self._environ, settings),
            cwd=self._home,
            worker=self._worker,
            cond=self._cond,
            pause=self._pause,
        )
        with self._cond:
            self._child, self._ready = child, False
            if self._closed or self._settings is None:  # decided while it was being started
                child.kill("stopped" if self._closed else "turned-off")
        return child

    def _configure_child(self, child: _Child, limit_s: float) -> Answer | Loaded | str:
        until = self._clock() + limit_s
        try:
            hello = json.loads(self._line(child, until).decode("ascii"))
            pid = hello["pid"] if set(hello) == {"pid"} else 0
        except (ValueError, TypeError, RecursionError):
            raise _Bad from None
        child.met(_count(pid, 1, 2**32 - 1))
        settings = child.settings
        config = {
            "variant": settings.variant,
            "model_dir": settings.model_dir,
            "threads": THREADS,
            "timeout_s": self._times.document,
        }
        return self._exchange(child, config, 0, 0, until - self._clock())

    def _exchange(
        self, child: _Child, value: Mapping[str, Any], n: int, size: int, limit_s: float
    ) -> Answer | Loaded | str:
        until = self._clock() + limit_s
        out_of_time = threading.Event()

        def expire() -> None:
            # Says so itself: the timer may wake a moment before the clock is at ``until`` (15 ms
            # on Windows with Python 3.12), and then the child seemed to have ended by itself.
            out_of_time.set()
            child.kill()

        # a child that does not read would hold up the write: past the limit it is ended
        guard = threading.Timer(max(limit_s, 0.0), expire)
        guard.daemon = True
        guard.start()
        try:
            child.send(value)
            return read_answer(self._line(child, until), n, size)
        except _Gone:
            if out_of_time.is_set() and not child.why:
                raise _Late from None
            raise
        finally:
            guard.cancel()

    def _line(self, child: _Child, until: float) -> bytes:
        with self._cond:
            while True:
                if child.talked:
                    raise _Bad
                if child.lines:
                    return child.lines.popleft()
                if child.ended:
                    raise _Gone
                left = until - self._clock()
                if left <= 0:
                    raise _Late
                self._cond.wait(left)

    def _end_child(self) -> None:
        with self._cond:
            child = self._child
        if child is not None:
            child.finish()
        with self._cond:
            self._child, self._ready = None, False

    def _drop_waiting(self, reason: str) -> None:
        with self._cond:
            self._drop_queue(reason)

    def _failed(self, child: _Child | None, reason: str) -> _NotScanned:
        """The child is no good: end it, and wait longer each time before the next one."""
        why = child.why if child is not None else ""
        self._end_child()
        if why:  # somebody ended it: not its fault
            return _NotScanned(why)
        with self._cond:
            now = self._clock()
            self._failures += 1
            pause = self._times.backoff * 2 ** (min(self._failures, 10) - 1)
            self._start_at = now + min(pause, self._times.backoff_most)
            if self._failures >= MAX_FAILURES:
                self._code, self._retry_at = reason, now + self._times.retry
        return _NotScanned(reason)

    def _refused(self, child: _Child, code: str) -> _NotScanned:
        """The child works and says that the scan does not: end it, and say what that means."""
        settings = child.settings
        self._end_child()
        reason = code
        if code in ("out-of-memory", "model-error") and self._free_commit() is not None:
            # A model that cannot be loaded for want of memory says so in many ways. If there is
            # enough now that the child is gone, it ran into our own limit.
            if not self._memory_for(settings):
                return _NotScanned("low-memory")
            if code == "out-of-memory":
                reason = "memory-limit"
        elif code == "out-of-memory":
            return _NotScanned("low-memory")
        elif code not in UNAVAILABLE:
            return self._failed(None, "bad-answer")
        with self._cond:
            if self._settings is not None and _model(self._settings) == _model(settings):
                self._code, self._retry_at = reason, self._clock() + self._times.retry
        return _NotScanned(reason)

    def _check(self, settings: ContentScan) -> None:
        """Is ipiscan here, does its version fit, are the files there? In a child that ends right
        away, so that the daemon itself never imports any of it."""
        code = "worker-exited"
        said: Answer | Loaded | str | None = None
        child: _Child | None = None
        again = False
        began, held = self._clock(), self._pause.held_s()
        try:
            child = self._start("check", settings, CHECK_LIMIT)
            said = self._configure_child(child, self._times.check)
        except _Late:
            # held up by decisions: that says nothing about ipiscan (review S-1 of M8)
            again = self._stood_still(began, held)
        except (_Gone, _Bad, OSError):
            pass
        finally:
            self._end_child()
        if isinstance(said, Loaded):
            self._loaded(said)
            code = ""
        elif isinstance(said, str):
            code = said if said in UNAVAILABLE else "model-error"
        with self._cond:
            self._checking = False
            asked_for = self._settings is not None and _model(self._settings) == _model(settings)
            mine = asked_for and not self._check_wanted and not (child is not None and child.why)
            if mine and again:  # still "checking": once more, later
                self._check_wanted, self._check_at = True, self._clock() + self._times.retry
            elif mine:
                self._code = code
                # what the check could not say, the next document finds out
                self._retry_at = self._clock() + (self._times.retry if said is not None else 0.0)


def _model(settings: ContentScan) -> tuple[str, str | None]:
    """What a score depends on."""
    return settings.variant, settings.model_dir


def child_settings(child: _Child | None, settings: ContentScan | None) -> ContentScan | None:
    return child.settings if child is not None else settings
