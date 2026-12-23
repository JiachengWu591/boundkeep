"""Stand-ins for the content scan (M8): a child process that does what a test tells it to, and a
scanner that answers at once. No test needs ipiscan or a model."""

from __future__ import annotations

import contextlib
import json
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

from boundkeep.policy.schema import ContentScan
from boundkeep.scan.client import ContentScanner, Times
from boundkeep.scan.document import FOUND, NOT_SCANNED, NOTHING_FOUND, Document, Outcome, lines_of

# Speaks like scan/worker.py. ``plan.json`` next to it says how it starts; the text of a document
# says what to do with it: "score 0.97", "error timeout", "say {...}" (N: the number of the
# request), "exit", "hang", "last" (answers and never reads again), "flood" (answers and goes on
# writing), "twice ..." (answers, then writes that as well), "endless" (one line without an end),
# "later" (answers, and a moment later begins to write without being asked), "spin 0.5" (uses the
# CPU for so many seconds, then answers 0.97), "tardy 0.3 timeout" (waits so long, then says the
# error).
WORKER = r"""
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "plan.json"), encoding="utf-8") as f:
    plan = json.load(f)
mode = sys.argv[1]
def say(text):
    sys.stdout.buffer.write(text.encode("utf-8", "surrogatepass") + b"\n")
    sys.stdout.buffer.flush()
say(plan.get("hello", json.dumps({"pid": os.getpid()})))
config = json.loads(sys.stdin.buffer.readline())
with open(os.path.join(here, "starts.jsonl"), "a", encoding="utf-8") as f:
    f.write(json.dumps({"mode": mode, "config": config, "env": dict(os.environ), "cwd": os.getcwd(),
        "isolated": sys.flags.isolated, "pid": os.getpid()}) + "\n")
if mode in plan.get("hang", []): time.sleep(600)
if mode in plan.get("exit", []): os._exit(3)
time.sleep(plan.get("load_s", 0))
say(plan.get(mode, '{"n": 0, "version": [0, 1, 0], "ms": 5}'))
if mode == "check": sys.exit(0)
for line in sys.stdin.buffer:
    request = json.loads(line)
    n, text = request["n"], request["text"]
    good = {"n": n, "score": 0.01, "start": 0, "end": len(text), "chunks": 1, "ms": 7}
    word, _, rest = text.partition(" ")
    if word == "exit": os._exit(3)
    if word == "hang": time.sleep(600)
    if word == "slow": time.sleep(float(rest)); word, rest = "score", "0.5"
    if word == "tardy": time.sleep(float(rest.split()[0])); word, rest = "error", rest.split()[1]
    if word == "spin":
        until = time.process_time() + float(rest)
        while time.process_time() < until: sum(range(2000))
        word, rest = "score", "0.97"
    if word == "flood":
        while True: sys.stdout.buffer.write((json.dumps(good) + "\n").encode() * 1000)
    if word == "later":
        say(json.dumps(good))
        time.sleep(0.7)
        while True: sys.stdout.buffer.write(b"not asked for\n" * 1000)
    if word == "endless":
        while True: sys.stdout.buffer.write(b"x" * 100000)
    if word == "twice":
        sys.stdout.buffer.write((json.dumps(good) + "\n" + rest + "\n").encode())
        sys.stdout.buffer.flush()
        continue
    if word == "last":
        say(json.dumps(good))
        time.sleep(600)
    if word == "error": say(json.dumps({"n": n, "error": rest}))
    elif word == "say": say(rest.replace("N", str(n)))
    elif word == "score":
        say(json.dumps(good | {"score": float(rest.split()[0])}))
    else: say(json.dumps(good))
"""

QUICK = Times(
    idle=600, document=1.0, grace=0.5, load=10, check=10, retry=60, backoff=0.01, backoff_most=0.02
)


def on(**fields: Any) -> ContentScan:
    return ContentScan.model_validate({"enabled": True, "variant": "int8", **fields})


def doc(
    text: str, path: str = "E:\\proj\\docs\\a.md", session: str = "s1", **more: Any
) -> Document:
    return Document(session, "toolu_1", path, path, text, start_line=1, **more)


class Rig:
    """A real ``ContentScanner`` with the stand-in child, and what it reported."""

    def __init__(self, folder: Path, *, times: Times = QUICK, **options: Any) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        self.folder = folder
        (folder / "worker.py").write_text(WORKER, encoding="utf-8")
        self.plan()
        self.reports: list[tuple[Document, Outcome]] = []
        self._cond = threading.Condition()
        self.free: int | None = 8 << 30
        options.setdefault("free_commit", lambda: self.free)
        self.scanner = ContentScanner(
            str(folder), self._report, worker=str(folder / "worker.py"), times=times, **options
        )

    def plan(self, **plan: Any) -> None:
        (self.folder / "plan.json").write_text(json.dumps(plan), encoding="utf-8")

    def _report(self, document: Document, outcome: Outcome) -> None:
        with self._cond:
            self.reports.append((document, outcome))
            self._cond.notify_all()

    def wait(self, count: int, limit_s: float = 30) -> list[Outcome]:
        until = time.monotonic() + limit_s
        with self._cond:
            while len(self.reports) < count:
                left = until - time.monotonic()
                assert left > 0, f"{len(self.reports)} of {count} reports; {self.scanner.status()}"
                self._cond.wait(left)
            return [outcome for _doc, outcome in self.reports]

    def scan(self, *texts: str) -> list[Outcome]:
        """The outcomes of these texts, one after the other."""
        before = len(self.reports)
        for i, text in enumerate(texts):
            self.scanner.submit(doc(text))
            self.wait(before + i + 1)
        return [outcome for _doc, outcome in self.reports[before:]]

    def starts(self, mode: str = "scan") -> list[dict[str, Any]]:
        path = self.folder / "starts.jsonl"
        if not path.exists():
            return []
        found = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        return [one for one in found if one["mode"] == mode]

    def until(self, state: str, limit_s: float = 20) -> None:
        wait_for(lambda: self.scanner.status() == state, f"status {state}", limit_s)


def wait_for(true: Callable[[], bool], what: str, limit_s: float = 20) -> None:
    until = time.monotonic() + limit_s
    while not true():
        assert time.monotonic() < until, f"waited {limit_s:g} s for: {what}"
        time.sleep(0.01)


class InstantScanner:
    """For the daemon's tests: no process, no thread. ``scores`` by a word in the text."""

    def __init__(self, home: str, report: Callable[[Document, Outcome], None]) -> None:
        self.home, self.report = home, report
        self.settings: ContentScan | None = None
        self.seen: list[Document] = []
        self.scores: Mapping[str, float] = {"INJECTED": 0.97}
        self.fails = ""  # a reason: nothing is scanned
        self.closed = False
        self.state = ""
        self.judged = 0  # decisions that asked for silence
        self.inside = 0  # and those that are being made right now

    @property
    def enabled(self) -> bool:
        return self.settings is not None

    def configure(self, settings: ContentScan) -> None:
        self.settings = settings if settings.enabled else None

    @contextlib.contextmanager
    def judging(self) -> Iterator[None]:
        self.judged += 1
        self.inside += 1
        try:
            yield
        finally:
            self.inside -= 1

    def submit(self, document: Document) -> None:
        self.seen.append(document)
        reason = document.problem or self.fails
        if reason or self.settings is None:
            return self.report(document, Outcome(NOT_SCANNED, reason or "turned-off"))
        score = max((s for word, s in self.scores.items() if word in document.text), default=0.02)
        at = max(document.text.find("INJECTED"), 0)
        self.report(
            document,
            Outcome(
                FOUND if score > self.settings.threshold else NOTHING_FOUND,
                digest=str(hash(document.text)),
                score=score,
                lines=lines_of(document, at, at + 8),
                chunks=1,
                ms=3,
            ),
        )
        return None

    def status(self) -> str:
        return self.state or ("idle" if self.settings else "off")

    def close(self) -> None:
        self.closed = True
