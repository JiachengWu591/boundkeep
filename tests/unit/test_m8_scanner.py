"""The daemon's side of the content scan (M8): its child process, the queue, and every way in
which a document is not scanned. The child is a stand-in (tests/helpers/scan.py)."""

from __future__ import annotations

import ctypes
import dataclasses
import json
import os
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, ClassVar

import pytest

from boundkeep.scan import client, winmem
from boundkeep.scan.client import (
    LIMITS,
    MAX_CACHED,
    MAX_QUEUED,
    MAX_QUEUED_CHARS,
    NEEDS,
    child_env,
    read_answer,
)
from boundkeep.scan.document import FOUND, NOT_SCANNED, NOTHING_FOUND, Outcome
from tests.helpers.scan import QUICK, Rig, doc, on, wait_for


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Callable[..., Rig]]:
    rigs: list[Rig] = []

    def made(**options: Any) -> Rig:
        rig = Rig(tmp_path / f"home{len(rigs)}", **options)
        rigs.append(rig)
        return rig

    yield made
    for rig in rigs:
        rig.scanner.close()


@pytest.fixture
def rig(make: Callable[..., Rig]) -> Rig:
    made = make()
    made.scanner.configure(on())
    return made


def alive(pid: int) -> bool:
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return True
    lib = winmem._kernel32()
    handle = lib.OpenProcess(0x1000 | 0x100000, False, pid)
    if not handle:
        return False
    lib.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    gone = lib.WaitForSingleObject(handle, 0) == 0
    lib.CloseHandle(handle)
    return not gone


def reasons(outcomes: list[Outcome]) -> list[tuple[str, str]]:
    return [(one.result, one.reason) for one in outcomes]


# -- the ordinary way ------------------------------------------------------------------------


def test_nothing_happens_while_it_is_off(make: Callable[..., Rig]) -> None:
    rig = make()
    rig.scanner.configure(on(enabled=False))
    rig.scanner.submit(doc("score 0.99"))
    time.sleep(0.1)
    assert rig.scanner.status() == "off"
    assert not rig.reports
    assert not rig.starts("check")


def test_a_cheap_check_first_and_the_model_only_for_the_first_document(rig: Rig) -> None:
    rig.until("idle")
    assert len(rig.starts("check")) == 1
    assert not rig.starts()
    [found] = rig.scan("score 0.97")
    assert (found.result, found.score, found.lines, found.chunks) == (FOUND, 0.97, (1, 1), 1)
    assert rig.scanner.status() == "running"
    assert len(rig.starts()) == 1
    assert rig.scan("score 0.12")[0].result == NOTHING_FOUND
    assert len(rig.starts()) == 1


def test_above_the_threshold_not_at_it(rig: Rig) -> None:
    assert [one.result for one in rig.scan("score 0.9", "score 0.90001")] == [NOTHING_FOUND, FOUND]


def test_the_same_text_is_scanned_once(rig: Rig) -> None:
    first, again = rig.scan("score 0.97", "score 0.97")
    assert (first.cached, again.cached) == (False, True)
    assert first.digest == again.digest
    assert again.score == 0.97
    assert again.ms == 0


def test_another_threshold_judges_the_kept_scores_again(rig: Rig) -> None:
    assert rig.scan("score 0.8")[0].result == NOTHING_FOUND
    rig.scanner.configure(on(threshold=0.7))
    [again] = rig.scan("score 0.8")
    assert (again.result, again.cached) == (FOUND, True)
    assert len(rig.starts()) == 1


@pytest.mark.parametrize("change", [{"variant": "fp32"}, {"model_dir": "E:\\models"}])
def test_another_model_forgets_the_scores_and_the_child(rig: Rig, change: dict[str, Any]) -> None:
    rig.scan("score 0.97")
    old = rig.starts()[0]["pid"]
    rig.scanner.configure(on(**change))
    [again] = rig.scan("score 0.97")
    assert not again.cached
    assert len(rig.starts()) == 2
    assert not alive(old)
    for name, value in change.items():
        assert rig.starts()[1]["config"][name] == value


def test_another_version_of_ipiscan_forgets_the_scores(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, idle=0.05))
    rig.scanner.configure(on())
    rig.scan("score 0.97")
    rig.until("idle")
    rig.plan(scan='{"n": 0, "version": [0, 1, 1], "ms": 5}')
    rig.scan("score 0.5")  # the new child says its version
    assert not rig.scan("score 0.97")[0].cached


def test_the_scores_kept_are_bounded(rig: Rig) -> None:
    rig.scan("score 0.97")
    for i in range(MAX_CACHED):
        rig.scanner._cache[f"other{i}"] = client.Answer(0.1, 0, 1, 1, 1)
    rig.scan("score 0.5")
    assert len(rig.scanner._cache) == MAX_CACHED
    assert not rig.scan("score 0.97")[0].cached  # the oldest went


# -- the child -------------------------------------------------------------------------------


def test_what_the_child_gets_to_know(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = "sk-BKCANARY-0123456789abcdef"
    env = {
        **{k: os.environ[k] for k in ("SystemRoot", "TEMP") if k in os.environ},
        "USERPROFILE" if os.name == "nt" else "HOME": str(tmp_path),
        "HF_HOME": "X:\\hf",
        "IPISCAN_MODEL_DIR": "X:\\model",
        "BOUNDKEEP_LLM_API_KEY": secret,
        "HF_TOKEN": secret,
        "PATH": "X:\\bin",
        "PYTHONPATH": "X:\\py",
        "HF_HUB_OFFLINE": "0",
    }
    rig = make(environ=env)
    rig.scanner.configure(on())
    rig.scan("score 0.5")
    [start] = rig.starts()
    got = {key.upper(): value for key, value in start["env"].items()}
    assert secret not in json.dumps(start)
    assert "PATH" not in got
    assert "PYTHONPATH" not in got
    assert got["HF_HOME"] == "X:\\hf"
    assert got["IPISCAN_MODEL_DIR"] == "X:\\model"
    assert got["HF_HUB_OFFLINE"] == got["HF_HUB_DISABLE_IMPLICIT_TOKEN"] == "1"
    assert got["HF_HUB_DISABLE_TELEMETRY"] == got["OPENBLAS_NUM_THREADS"] == "1"
    assert start["isolated"] == 1
    assert os.path.samefile(start["cwd"], rig.folder)
    assert start["config"] == {
        "variant": "int8", "model_dir": None, "threads": 4, "timeout_s": QUICK.document
    }  # fmt: skip


def test_the_folder_of_the_policy_comes_before_the_variable() -> None:
    env = {"IPISCAN_MODEL_DIR": "X:\\a"}
    assert child_env(env, on())["IPISCAN_MODEL_DIR"] == "X:\\a"
    assert "IPISCAN_MODEL_DIR" not in child_env(env, on(model_dir="X:\\b"))


def test_after_ten_idle_minutes_the_child_ends_and_the_next_document_starts_one(
    make: Callable[..., Rig],
) -> None:
    rig = make(times=dataclasses.replace(QUICK, idle=0.3))
    rig.scanner.configure(on())
    rig.scan("score 0.5")
    first = rig.starts()[0]["pid"]
    rig.until("idle")
    wait_for(lambda: not alive(first), "the interpreter to end", 5)
    assert rig.scan("score 0.6")[0].result == NOTHING_FOUND
    assert len(rig.starts()) == 2
    assert client.Times().idle == 600


def test_the_wait_for_an_answer_ends_by_itself(rig: Rig) -> None:
    """The timer that ends a child is the first way out; a child whose pipe stays open although it
    was ended (something else holds the other end) is the reason for the second."""

    class Open:
        lines: ClassVar[list[bytes]] = []
        ended = talked = False

    began = time.monotonic()
    with pytest.raises(client._Late):
        rig.scanner._line(Open(), rig.scanner._clock() + 0.2)  # type: ignore[arg-type]
    assert time.monotonic() - began < 2


def test_the_ten_minutes_begin_again_with_every_document(make: Callable[..., Rig]) -> None:
    now = [1000.0]
    rig = make(times=dataclasses.replace(QUICK, idle=600), clock=lambda: now[0])

    def later(seconds: float) -> None:
        now[0] += seconds
        with rig.scanner._cond:
            rig.scanner._cond.notify_all()

    rig.scanner.configure(on())
    rig.scan("score 0.5")
    later(400)
    rig.scan("score 0.6")
    later(400)
    time.sleep(0.2)
    assert rig.scanner.status() == "running"
    later(201)
    rig.until("idle")


def test_a_document_that_comes_while_the_child_is_being_ended_waits_for_the_next(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make(times=dataclasses.replace(QUICK, idle=0.05))
    ending, go = threading.Event(), threading.Event()
    real = client._Child.finish

    def finish(self: client._Child) -> None:
        if self.settings.enabled and rig.starts():
            ending.set()
            assert go.wait(10)
        real(self)

    rig.scanner.configure(on())
    rig.until("idle")
    monkeypatch.setattr(client._Child, "finish", finish)
    rig.scan("score 0.5")
    assert ending.wait(10)
    rig.scanner.submit(doc("score 0.97"))
    time.sleep(0.05)
    assert len(rig.reports) == 1
    assert len(rig.starts()) == 1
    go.set()
    assert rig.wait(2)[1].result == FOUND
    assert len(rig.starts()) == 2


def test_never_more_than_one_child(rig: Rig) -> None:
    for i in range(6):
        rig.scanner.submit(doc(f"score 0.{i + 1}"))
    rig.wait(6)
    assert len(rig.starts()) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows: job objects")
def test_the_interpreter_is_in_the_job_with_its_limit(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``python.exe`` of a virtual environment only starts the interpreter; both must end."""
    added: list[int] = []  # only what was started: the child has no say in it (review MS-7)
    real = winmem.LimitedJob.add

    def add(self: winmem.LimitedJob, pid: int) -> None:
        added.append(pid)
        real(self, pid)

    monkeypatch.setattr(winmem.LimitedJob, "add", add)
    rig.scan("score 0.5")
    pid = rig.starts()[0]["pid"]
    child = rig.scanner._child
    assert child is not None
    assert child._job is not None
    assert added[-1] == child._proc.pid
    assert len(added) == 2  # the check, and this one
    assert alive(pid)
    monkeypatch.setattr(child._proc, "kill", lambda: None)  # the job alone must be enough
    child.kill()
    wait_for(lambda: not alive(pid), "the interpreter to end", 5)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows: job objects")
def test_the_job_limits_memory(tmp_path: Path) -> None:
    import subprocess

    code = (
        "import os, sys\nprint(os.getpid(), flush=True)\nsys.stdin.readline()\n"
        "try: b = bytearray(300 * 2**20); print('got it')\nexcept MemoryError: print('refused')"
    )
    said = []
    for limit in (200 << 20, 600 << 20):
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", code],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, creationflags=winmem.CREATE_SUSPENDED,
        )  # fmt: skip
        assert proc.stdout is not None
        assert proc.stdin is not None
        job = winmem.LimitedJob(limit)
        job.add(proc.pid)
        winmem.resume(proc.pid)
        assert int(proc.stdout.readline())
        out, _ = proc.communicate(b"\n", timeout=20)
        said.append(out.strip())
        job.close()
    assert said == [b"refused", b"got it"]


# -- not scanned -----------------------------------------------------------------------------


@pytest.mark.parametrize("code", ["not-installed", "wrong-version", "model-missing", "model-error"])
def test_what_the_check_finds_is_said_and_tried_again_once_a_minute(
    make: Callable[..., Rig], code: str
) -> None:
    now = [1000.0]
    rig = make(clock=lambda: now[0] + time.monotonic() % 1e-6)
    rig.plan(check=json.dumps({"n": 0, "error": code}), scan=json.dumps({"n": 0, "error": code}))
    rig.scanner.configure(on())
    rig.until(f"unavailable:{code}")
    assert reasons(rig.scan("score 0.9", "score 0.8")) == [(NOT_SCANNED, code)] * 2
    assert not rig.starts()  # within the minute nobody tries
    now[0] += 61
    assert reasons(rig.scan("score 0.9", "score 0.8")) == [(NOT_SCANNED, code)] * 2
    assert len(rig.starts()) == 1  # one try, not two
    rig.plan()
    now[0] += 61
    assert rig.scan("score 0.95")[0].result == FOUND
    assert rig.scanner.status() == "running"


@pytest.mark.parametrize(
    ("text", "reason", "goes_on"),
    [
        ("error timeout", "timeout", True),
        ("error input", "no-text", True),
        ("exit", "worker-exited", False),
        ("hang", "timeout", False),
        ('say {"n": N, "score": 0.1, "start": 0, "end": 1, "chunks": 1, "ms": 1, "more": 1}',
         "bad-answer", False),
        ("say not json", "bad-answer", False),
        ('say {"n": N, "error": "something the text said"}', "bad-answer", False),
    ],
)  # fmt: skip
def test_one_document_goes_wrong_and_the_next_is_scanned(
    rig: Rig, text: str, reason: str, goes_on: bool
) -> None:
    rig.scan("score 0.2")
    rig.scanner.submit(doc(text))
    rig.scanner.submit(doc("score 0.97"))
    _first, bad, after = rig.wait(3)
    assert (bad.result, bad.reason, bad.score) == (NOT_SCANNED, reason, None)
    assert after.result == FOUND
    assert len(rig.starts()) == (1 if goes_on else 2)
    assert not goes_on or rig.scanner._failures == 0


def test_a_child_that_does_not_read_is_ended_as_well(rig: Rig) -> None:
    rig.scan("last")
    began = time.monotonic()
    rig.scanner.submit(doc("x" * 200_000))  # more than a pipe holds: the write itself waits
    rig.scanner.submit(doc("score 0.97"))
    assert reasons(rig.wait(3)[1:]) == [(NOT_SCANNED, "timeout"), (FOUND, "")]
    assert time.monotonic() - began < 10


def test_failures_in_a_row_open_the_breaker(make: Callable[..., Rig]) -> None:
    now = [1000.0]
    rig = make(clock=lambda: now[0] + time.monotonic())
    rig.scanner.configure(on())
    rig.until("idle")
    outcomes = rig.scan(*["exit"] * client.MAX_FAILURES)
    assert reasons(outcomes) == [(NOT_SCANNED, "worker-exited")] * client.MAX_FAILURES
    assert rig.scanner.status() == "unavailable:worker-exited"
    before = len(rig.starts())
    assert rig.scan("score 0.97")[0].reason == "worker-exited"
    assert len(rig.starts()) == before
    now[0] += 61
    assert rig.scan("score 0.97")[0].result == FOUND
    assert rig.scanner.status() == "running"
    assert rig.scanner._failures == 0


def test_the_pause_after_a_failure_doubles_up_to_its_limit(make: Callable[..., Rig]) -> None:
    times = dataclasses.replace(QUICK, backoff=0.5, backoff_most=30)
    rig = make(times=times, clock=lambda: 100.0)
    pauses = []
    for _ in range(9):
        rig.scanner._failed(None, "worker-exited")
        pauses.append(rig.scanner._start_at - 100.0)
    assert pauses == [0.5, 1, 2, 4, 8, 16, 30, 30, 30]


def test_the_next_child_waits_for_the_pause_and_the_documents_with_it(
    make: Callable[..., Rig],
) -> None:
    rig = make(times=dataclasses.replace(QUICK, backoff=0.4, backoff_most=0.4))
    rig.scanner.configure(on())
    rig.scan("score 0.1", "exit")
    began = time.monotonic()
    assert rig.scan("score 0.97")[0].result == FOUND
    assert time.monotonic() - began > 0.35


def test_loading_that_does_not_end(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, load=0.7))
    rig.plan(hang=["scan"])
    rig.scanner.configure(on())
    for i in range(3):
        rig.scanner.submit(doc(f"score 0.{i}"))
    assert reasons(rig.wait(3)) == [(NOT_SCANNED, "load-timeout")] * 3  # those that waited, too
    assert rig.scanner._failures == 1
    assert client.Times().load == 120
    assert client.Times().document == 300


@pytest.mark.parametrize("hello", ["no json", '{"pid": 0}', '{"pid": "1"}', '{"pid": 1, "x": 2}'])
def test_a_child_that_does_not_begin_as_it_should(make: Callable[..., Rig], hello: str) -> None:
    rig = make()
    rig.plan(hello=hello)
    rig.scanner.configure(on())
    assert reasons(rig.scan("score 0.97")) == [(NOT_SCANNED, "bad-answer")]


# -- memory ----------------------------------------------------------------------------------


@pytest.mark.parametrize("variant", ["int8", "fp32"])
def test_no_child_without_enough_memory(make: Callable[..., Rig], variant: str) -> None:
    rig = make()
    rig.scanner.configure(on(variant=variant))
    rig.until("idle")
    rig.free = NEEDS[variant] - 1
    assert reasons(rig.scan("score 0.97")) == [(NOT_SCANNED, "low-memory")]
    assert not rig.starts()
    assert rig.scanner.status() == "idle"
    rig.free = NEEDS[variant]
    assert rig.scan("score 0.97")[0].result == FOUND  # the next one looks again


def test_memory_that_cannot_be_measured_stops_nothing(rig: Rig) -> None:
    rig.until("idle")
    rig.free = None
    assert rig.scan("score 0.97")[0].result == FOUND


def test_the_measured_peaks_fit_between_limit_and_need() -> None:
    peaks = {"int8": 798 << 20, "fp32": 2045 << 20}  # docs/m8-plan.md 6.1
    for variant, peak in peaks.items():
        assert peak < LIMITS[variant] < NEEDS[variant]
        assert peak + (500 << 20) <= NEEDS[variant]


@pytest.mark.parametrize("where", ["load", "scan"])
@pytest.mark.parametrize("free", ["plenty", "little", "unknown"])
def test_bad_allocation(make: Callable[..., Rig], where: str, free: str) -> None:
    rig = make()
    if where == "load":
        rig.plan(scan='{"n": 0, "error": "out-of-memory"}')
    rig.scanner.configure(on())
    rig.until("idle")
    looks = iter([8 << 30])
    after = {"plenty": NEEDS["int8"], "little": NEEDS["int8"] - 1, "unknown": None}[free]
    rig.scanner._free_commit = lambda: next(looks, after)  # enough at the start, then as given
    reason = "memory-limit" if free == "plenty" else "low-memory"
    assert reasons(rig.scan("error out-of-memory")) == [(NOT_SCANNED, reason)]
    assert rig.scanner._child is None
    state = "unavailable:memory-limit" if free == "plenty" else "idle"
    assert rig.scanner.status() == state


def test_a_model_that_is_refused_while_memory_is_short_is_not_called_wrong(
    make: Callable[..., Rig],
) -> None:
    rig = make()
    rig.plan(scan='{"n": 0, "error": "model-error"}')
    rig.scanner.configure(on())
    rig.until("idle")
    looks = iter([8 << 30])
    rig.scanner._free_commit = lambda: next(looks, 100)
    assert reasons(rig.scan("score 0.9")) == [(NOT_SCANNED, "low-memory")]
    assert rig.scanner.status() == "idle"


# -- the queue -------------------------------------------------------------------------------


def test_the_queue_is_full_by_number(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=20))
    rig.scanner.configure(on())
    rig.scanner.submit(doc("slow 1"))
    wait_for(lambda: bool(rig.starts()) and not rig.scanner._queue, "the first to be taken")
    for i in range(MAX_QUEUED + 2):
        rig.scanner.submit(doc(f"score 0.{i}"))
    full = [one.reason for one in rig.wait(2)[:2]]
    assert full == ["queue-full", "queue-full"]  # at once, before the slow one is done
    assert all(one.result != NOT_SCANNED for one in rig.wait(MAX_QUEUED + 3)[2:])


def test_the_queue_is_full_by_characters(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=20))
    rig.scanner.configure(on())
    rig.scanner.submit(doc("slow 1"))
    wait_for(lambda: bool(rig.starts()) and not rig.scanner._queue, "the first to be taken")
    size = MAX_QUEUED_CHARS // 8
    for i in range(8):
        rig.scanner.submit(doc(f"{i}".ljust(size, "x")))  # exactly as much as there is room for
    assert not rig.reports
    rig.scanner.submit(doc("x"))
    assert reasons(rig.wait(1)[:1]) == [(NOT_SCANNED, "queue-full")]


def test_problems_known_before_are_reported_as_they_are(rig: Rig) -> None:
    for problem in ("elided", "no-text", "empty", "too-large"):
        rig.scanner.submit(doc("", problem=problem))
    assert reasons(rig.wait(4)) == [
        (NOT_SCANNED, one) for one in ("elided", "no-text", "empty", "too-large")
    ]
    assert not rig.starts()


# -- turned off, stopped -----------------------------------------------------------------------


@pytest.mark.parametrize("how", ["turned-off", "stopped"])
def test_ended_in_the_middle(make: Callable[..., Rig], how: str) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=60))
    rig.scanner.configure(on())
    rig.scan("score 0.5")
    pid = rig.starts()[0]["pid"]
    rig.scanner.submit(doc("hang"))
    rig.scanner.submit(doc("score 0.97"))
    rig.scanner.submit(doc("score 0.98"))
    wait_for(lambda: len(rig.scanner._queue) == 2, "the first to be taken")
    began = time.monotonic()
    if how == "stopped":
        rig.scanner.close()
    else:
        rig.scanner.configure(on(enabled=False))
    assert reasons(rig.wait(4)[1:]) == [(NOT_SCANNED, how)] * 3
    assert time.monotonic() - began < 5
    wait_for(lambda: not alive(pid), "the child to end", 5)
    assert rig.scanner._failures == 0
    if how == "turned-off":
        assert rig.scanner.status() == "off"
        rig.scanner.configure(on())
        assert rig.scan("score 0.97")[0].result == FOUND


def test_off_and_on_again_does_not_bring_back_what_waited(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=60))
    rig.scanner.configure(on())
    rig.scanner.submit(doc("hang"))
    rig.scanner.submit(doc("score 0.97"))
    wait_for(lambda: bool(rig.starts()) and len(rig.scanner._queue) == 1, "the first to be taken")
    rig.scanner.configure(on(enabled=False))
    rig.scanner.configure(on())
    assert reasons(rig.wait(2)) == [(NOT_SCANNED, "turned-off")] * 2


def test_a_child_that_went_away_while_idle_costs_no_document(rig: Rig) -> None:
    rig.scan("score 0.5")
    child = rig.scanner._child
    assert child is not None
    child.kill()
    wait_for(lambda: child.ended, "the child to end")
    assert rig.scan("score 0.97")[0].result == FOUND
    assert len(rig.starts()) == 2


def test_turned_off_while_it_loads(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, load=60))
    rig.plan(hang=["scan"])
    rig.scanner.configure(on())
    rig.scanner.submit(doc("score 0.97"))
    wait_for(lambda: bool(rig.starts()), "the child to start")
    rig.until("loading")
    rig.scanner.configure(on(enabled=False))
    assert reasons(rig.wait(1)) == [(NOT_SCANNED, "turned-off")]


def test_a_report_that_raises_does_not_stop_the_scanner(make: Callable[..., Rig]) -> None:
    rig = make()
    real, calls = rig.scanner._report, []

    def report(document: Any, outcome: Outcome) -> None:
        calls.append(outcome)
        if len(calls) == 1:
            raise RuntimeError("no")
        real(document, outcome)

    rig.scanner._report = report
    rig.scanner.configure(on())
    rig.scanner.submit(doc("score 0.5"))
    rig.scanner.submit(doc("score 0.97"))
    assert rig.wait(1)[0].result == FOUND
    assert len(rig.starts()) == 1  # and the child is none the worse for it


# -- answers ---------------------------------------------------------------------------------

GOOD = {"n": 3, "score": 0.5, "start": 2, "end": 9, "chunks": 1, "ms": 4}


def line(value: object) -> bytes:
    return (json.dumps(value) + "\n").encode("ascii")


def test_answers_that_count() -> None:
    assert read_answer(line(GOOD), 3, 10) == client.Answer(0.5, 2, 9, 1, 4)
    assert read_answer(line(GOOD | {"score": 1}), 3, 10) == client.Answer(1.0, 2, 9, 1, 4)
    assert read_answer(line({"n": 3, "error": "timeout"}), 3, 10) == "timeout"
    assert read_answer(line({"n": 0, "version": [0, 1, 0], "ms": 1}), 0, 0) == client.Loaded(
        (0, 1, 0)
    )


@pytest.mark.parametrize(
    "change",
    [
        {"n": 2}, {"n": "3"}, {"n": True}, {"score": 1.01}, {"score": -0.1}, {"score": True},
        {"score": "0.5"}, {"score": None}, {"start": 10}, {"start": -1}, {"end": 11},
        {"end": 9.0}, {"chunks": True}, {"ms": True}, {"chunks": 0}, {"ms": -1},
        {"text": "x"}, {"error": "timeout"},
    ],
    ids=str,
)  # fmt: skip
def test_answers_that_do_not(change: dict[str, Any]) -> None:
    with pytest.raises(client._Bad):
        read_answer(line(GOOD | change), 3, 10)


@pytest.mark.parametrize(
    "raw",
    [
        b"", b"{}\n", b"[]\n", b"null\n", b"\xff\n", line(GOOD)[:-1], b'{"n": 3}\n',
        line(GOOD).replace(b"0.5", b"NaN"), line(GOOD).replace(b"0.5", b"1e999"),
        b"[" * 4000 + b"\n", line(GOOD).replace(b"\n", b" " * 5000 + b"\n"),
        line({"n": 3, "error": "no such code"}), line({"n": 3, "error": ["timeout"]}),
        line({"n": 3, "error": "memory-limit"}),
    ],
    ids=lambda raw: str(raw[:30]),
)  # fmt: skip
def test_lines_that_are_no_answer(raw: bytes) -> None:
    with pytest.raises(client._Bad):
        read_answer(raw, 3, 10)


@pytest.mark.parametrize("version", [[0, 1], [0, 1, 0, 0], [0, 1, -1], [0, 1, "0"], "0.1.0"])
def test_versions_that_are_none(version: object) -> None:
    with pytest.raises(client._Bad):
        read_answer(line({"n": 0, "version": version, "ms": 1}), 0, 0)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows")
def test_free_memory_is_a_plausible_number() -> None:
    free = winmem.free_commit()
    assert free is not None
    assert 0 <= free < 1 << 50
