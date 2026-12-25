"""The second round of fixes after the X1 review of M8 (docs/reviews/M8-review-2.md, spec revision
80): the scan stands still while this computer judges a call (MS-1, R-1), and the find that came
first keeps a place in the hint (R-2). The child is a stand-in (tests/helpers/scan.py), but a real
process; ``scripts/compare_busy_scan.py`` measures the time that is saved, with the real one."""

from __future__ import annotations

import ctypes
import dataclasses
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from boundkeep import protocol
from boundkeep.daemon import pipeline, server
from boundkeep.scan import client, pause, stats, winmem
from boundkeep.scan.client import ContentScanner
from boundkeep.scan.document import FOUND, NOT_SCANNED, NOTHING_FOUND, Outcome
from boundkeep.scan.hint import MAX_WAITING, Find, Hints
from boundkeep.scan.pause import DONE, FAILED, GONE, NO_CALL, NOT_RESUMED, Group, Pause
from tests.helpers.llm_server import FakeLLMServer, Reply, Seen, tool_call_answer
from tests.helpers.scan import QUICK, WORKER, Rig, doc, on, wait_for
from tests.unit.test_m8_daemon import Rig as DaemonRig
from tests.unit.test_m8_daemon import call, checks
from tests.unit.test_m8_scanner import alive, reasons

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows: the calls and the clock")


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Callable[..., Rig]]:
    rigs: list[Rig] = []

    def made(**options: Any) -> Rig:
        rig = Rig(tmp_path / f"home{len(rigs)}", **options)
        rigs.append(rig)
        rig.scanner.configure(on())
        return rig

    yield made
    for rig in rigs:
        rig.scanner.close()


# -- when it stops and when it goes on -------------------------------------------------------


class Target:
    """Writes down what it is told. ``says``: the answers to ``stop`` and to ``go``."""

    def __init__(self, *, able: bool = True, stop: str = DONE, go: str = DONE) -> None:
        self.able, self.says = able, {"stop": stop, "go": go}
        self.told: list[str] = []
        self.closed = 0

    def _say(self, what: str) -> str:
        self.told.append(what)
        if self.says[what] == "raises":
            raise OSError(what)
        return self.says[what]

    def stop(self) -> str:
        return self._say("stop")

    def go(self) -> str:
        return self._say("go")

    def close(self) -> None:
        self.closed += 1


def quick(target: Target | None, end: Callable[[], None] = lambda: None, **more: Any) -> Pause:
    made = Pause(**{"most_s": 5.0, "look_s": 0.02, **more})
    if target is not None:
        made.attach(target, end)
    return made


def test_it_stands_still_for_as_long_as_one_decision_is_made() -> None:
    target = Target()
    here = quick(target)
    first, second = here.judging(), here.judging()
    with here.judging():
        assert target.told == ["stop"]
    assert target.told == ["stop", "go"]
    first.__enter__()
    second.__enter__()
    first.__exit__(None, None, None)
    time.sleep(0.1)
    assert target.told == ["stop", "go", "stop"]  # the other one is still being made
    second.__exit__(None, None, None)
    assert target.told == ["stop", "go", "stop", "go"]
    assert here.problem() == ""
    here.detach()
    assert (target.told[-1], target.closed) == ("go", 1)


def test_a_decision_that_goes_wrong_lets_it_go_on() -> None:
    target = Target()
    here = quick(target)
    with pytest.raises(ZeroDivisionError), here.judging():
        raise ZeroDivisionError
    assert target.told == ["stop", "go"]


def test_a_decision_that_hangs_does_not_keep_it_still() -> None:
    """Its answer was given long ago: ``MOST_S`` is what the daemon waits for a review."""
    assert server.DEFAULT_DECISION_TIMEOUT_S == pause.MOST_S
    target = Target()
    here = quick(target, most_s=0.3)
    stuck = here.judging()
    began = time.monotonic()
    stuck.__enter__()
    wait_for(lambda: target.told == ["stop", "go"], "it to go on", 5)
    assert 0.25 < time.monotonic() - began < 1.5
    with here.judging():  # another decision is not worse off for it
        assert target.told[2:] == ["stop"]
    assert target.told[2:] == ["stop", "go"]
    stuck.__exit__(None, None, None)
    time.sleep(0.1)
    assert target.told[2:] == ["stop", "go"]


def test_a_new_child_stands_still_at_once_and_the_old_one_is_let_go() -> None:
    old, new = Target(), Target()
    here = quick(old)
    with here.judging():
        here.detach()
        assert (old.told, old.closed) == (["stop", "go"], 1)
        here.attach(new, lambda: None)
        assert new.told == ["stop"]
    assert new.told == ["stop", "go"]
    assert old.told == ["stop", "go"]


def test_without_a_child_nothing_happens() -> None:
    here = quick(None)
    with here.judging():
        pass
    here.detach()
    assert here.problem() == ""


def test_nobody_looks_after_it_any_more_once_the_child_is_gone() -> None:
    here = quick(Target())
    watcher = here._watcher
    assert watcher is not None
    here.detach()
    watcher.join(5)
    assert not watcher.is_alive()
    here.attach(Target(), lambda: None)
    assert here._watcher is not None
    assert here._watcher is not watcher


# -- whatever goes wrong with it, the decision is made ---------------------------------------


@pytest.mark.parametrize("stop", [FAILED, "raises"])
def test_a_child_that_cannot_be_stopped_goes_on_and_it_is_said(stop: str) -> None:
    target = Target(stop=stop)
    here = quick(target, look_s=60)
    with here.judging():
        assert target.told == ["stop", "go"]  # should a part of it stand still
    assert here.problem() == FAILED
    assert here.problem() == ""  # said once
    target.says["stop"] = DONE
    with here.judging():  # tried again with the next one
        assert target.told == ["stop", "go", "stop"]


def test_a_system_without_the_call_is_not_asked() -> None:
    target = Target(able=False)
    here = quick(target)
    assert here.problem() == ""  # no decision has needed it yet
    with here.judging():
        pass
    assert target.told == []
    assert here.problem() == NO_CALL


def test_nothing_that_goes_wrong_reaches_the_decision() -> None:
    class Broken(Target):
        @property
        def able(self) -> bool:
            raise ZeroDivisionError

        @able.setter
        def able(self, _value: bool) -> None:
            pass

    here = quick(Broken(), look_s=60)
    with here.judging():
        pass
    assert here.problem() == FAILED


def test_a_child_that_has_ended_is_no_fault() -> None:
    target, ended = Target(stop=GONE, go=GONE), threading.Event()
    here = quick(target, ended.set)
    with here.judging():
        pass
    assert here.problem() == ""
    target.says["stop"] = DONE  # and one that ends while it stands still
    with here.judging():
        pass
    time.sleep(0.1)  # long enough for the one that looks after it
    assert here.problem() == ""
    assert not ended.is_set()


@pytest.mark.parametrize("go", [FAILED, "raises"])
def test_a_child_that_does_not_go_on_is_ended(go: str) -> None:
    target, ended = Target(go=go), threading.Event()
    here = quick(target, ended.set)
    began = time.monotonic()
    with here.judging():
        assert not ended.is_set()
    assert time.monotonic() - began < 1
    assert ended.wait(5)
    assert here.problem() == NOT_RESUMED


def test_ending_the_child_is_never_the_decision_s_work() -> None:
    who: list[str] = []
    target, ended = Target(go=FAILED), threading.Event()

    def end() -> None:
        who.append(threading.current_thread().name)
        ended.set()

    here = quick(target, end)
    with here.judging():
        pass
    assert ended.wait(5)
    assert set(who) == {"boundkeep-scan-pause"}


def test_a_call_that_hangs_holds_up_no_decision() -> None:
    entered, release = threading.Event(), threading.Event()

    class Hangs(Target):
        def stop(self) -> str:
            entered.set()
            release.wait(20)
            return super().stop()

    target = Hangs()
    here = quick(target)

    def judge() -> None:
        with here.judging():
            pass

    first = threading.Thread(target=judge, daemon=True)
    first.start()
    assert entered.wait(5)
    began = time.monotonic()
    judge()
    assert time.monotonic() - began < 2 * pause.WAIT_S + 0.5
    assert here.problem() == FAILED
    release.set()
    first.join(5)
    wait_for(lambda: target.told == ["stop", "go"], "it to go on", 5)


def test_a_lock_that_is_not_free_at_the_end_is_made_up_for() -> None:
    target = Target()
    here = quick(target, wait_s=0.01)
    one = here.judging()
    one.__enter__()
    with here._lock:
        one.__exit__(None, None, None)
        assert target.told == ["stop"]
    wait_for(lambda: target.told == ["stop", "go"], "it to go on", 5)


def test_no_child_without_somebody_to_look_after_it(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    target = Target()
    here = Pause()
    monkeypatch.setattr(threading.Thread, "start", refuse)
    with pytest.raises(RuntimeError):
        here.attach(target, lambda: None)
    assert target.closed == 1
    with here.judging():
        assert target.told == []


# -- the real process ------------------------------------------------------------------------


def cpu(pid: int) -> float:
    """Seconds of CPU a process has used."""
    lib = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    lib.OpenProcess.restype = ctypes.c_void_p
    process = ctypes.c_void_p(lib.OpenProcess(0x1000, False, pid))
    assert process.value
    times = (ctypes.c_uint64 * 4)()
    known = lib.GetProcessTimes(process, *(ctypes.byref(times, 8 * i) for i in range(4)))
    lib.CloseHandle(process)
    assert known
    return float(times[2] + times[3]) / 1e7


def used(pid: int, seconds: float) -> float:
    before = cpu(pid)
    time.sleep(seconds)
    return cpu(pid) - before


def at_work(rig: Rig, count: int = 1) -> int:
    """The interpreter that scans, once it is busy."""
    wait_for(lambda: len(rig.starts()) >= count, f"child {count}")
    pid = int(rig.starts()[-1]["pid"])
    wait_for(lambda: used(pid, 0.05) > 0.02, "it to be busy")
    return pid


@windows
def test_the_interpreter_itself_stands_still_and_then_finishes(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=30))
    rig.scanner.submit(doc("spin 1.5"))
    pid = at_work(rig)
    child = rig.scanner._child
    assert child is not None
    if sys.prefix != sys.base_prefix:  # the launcher of a virtual environment is another process
        assert pid != child._proc.pid
    with rig.scanner.judging():
        assert used(pid, 0.4) == 0
    assert used(pid, 0.3) > 0.1
    [one] = rig.wait(1)
    assert (one.result, one.not_paused) == (FOUND, "")


@windows
def test_a_child_that_was_started_anew_stands_still_as_well(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=30))
    assert reasons(rig.scan("exit")) == [(NOT_SCANNED, "worker-exited")]
    rig.scanner.submit(doc("spin 1.0"))
    pid = at_work(rig, 2)
    with rig.scanner.judging():
        assert used(pid, 0.3) == 0
    assert rig.wait(2)[1].result == FOUND


@windows
def test_a_child_that_starts_while_something_is_judged(make: Callable[..., Rig]) -> None:
    rig = make()
    wait_for(lambda: rig.scanner.status() == "idle", "the check")
    with rig.scanner.judging():
        rig.scanner.submit(doc("score 0.97"))
        wait_for(lambda: rig.scanner._pause._held, "the new child to stand still")
        time.sleep(0.3)
        assert rig.starts() == []  # it has not even read what to load
    assert reasons(rig.wait(1)) == [(FOUND, "")]


@windows
def test_it_runs_as_fast_as_anything_else_when_nothing_is_judged(make: Callable[..., Rig]) -> None:
    """Revision 79 had it at a low priority and in the power saving mode; on a computer that was
    busy with something else it then all but stopped (review R-1)."""

    def speed(pid: int) -> tuple[int, int]:
        lib = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined,unused-ignore]
        lib.OpenProcess.restype = ctypes.c_void_p
        process = ctypes.c_void_p(lib.OpenProcess(0x1000, False, pid))
        state = (ctypes.c_uint32 * 3)(1, 0, 0)
        assert lib.GetProcessInformation(process, 4, ctypes.byref(state), 12)
        priority = int(lib.GetPriorityClass(process))
        lib.CloseHandle(process)
        return priority, state[1] & state[2] & 1

    rig = make()
    assert rig.scan("score 0.97")[0].result == FOUND
    assert speed(rig.starts()[0]["pid"]) == (speed(os.getpid())[0], 0)


@windows
@pytest.mark.parametrize("how", ["closed", "turned off", "killed"])
def test_a_child_that_stands_still_can_be_ended(make: Callable[..., Rig], how: str) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=30))
    rig.scanner.submit(doc("spin 20"))
    pid = at_work(rig)
    began = time.monotonic()
    with rig.scanner.judging():
        assert used(pid, 0.1) == 0
        if how == "closed":
            rig.scanner.close()
        elif how == "turned off":
            rig.scanner.configure(on(enabled=False))
        else:
            child = rig.scanner._child
            assert child is not None
            child.kill()
        wait_for(lambda: not alive(pid), "the interpreter to end", 5)
    assert time.monotonic() - began < 6
    why = {"closed": "stopped", "turned off": "turned-off", "killed": "worker-exited"}[how]
    assert reasons(rig.wait(1)) == [(NOT_SCANNED, why)]
    wait_for(lambda: rig.scanner._pause._target is None, "the handle to be closed")


@windows
def test_when_calls_never_stop_coming_it_is_not_scanned_and_said_so(
    make: Callable[..., Rig],
) -> None:
    """Revision 81 calls it ``paused``, not ``timeout`` (test_m8_x1_fixes3.py has the rest)."""
    rig = make(times=dataclasses.replace(QUICK, document=0.6, grace=0.4))
    assert rig.scan("score 0.5")[0].result == NOTHING_FOUND
    over = threading.Event()

    def judge() -> None:
        while not over.is_set():
            with rig.scanner.judging():
                time.sleep(0.02)

    judges = [threading.Thread(target=judge, daemon=True) for _ in range(6)]
    for one in judges:
        one.start()
    wait_for(lambda: rig.scanner._pause._held, "the first decision")
    try:
        rig.scanner.submit(doc("spin 0.5"))
        assert reasons(rig.wait(2)[1:]) == [(NOT_SCANNED, "paused")]
    finally:
        over.set()
        for one in judges:
            one.join(5)
    assert reasons(rig.scan("score 0.97")) == [(FOUND, "")]


def handles() -> int:
    """How many this process holds."""
    lib = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined,unused-ignore]
    lib.GetCurrentProcess.restype = ctypes.c_void_p
    count = ctypes.c_uint32()
    here = ctypes.c_void_p(lib.GetCurrentProcess())
    assert lib.GetProcessHandleCount(here, ctypes.byref(count))
    return count.value


@windows
def test_each_child_gives_its_handle_back(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    held: list[winmem.Interpreter] = []
    real = pause.Pause.attach

    def attach(self: Pause, target: Any, end: Callable[[], None]) -> None:
        held.append(target)
        real(self, target, end)

    monkeypatch.setattr(pause.Pause, "attach", attach)
    rig = make(times=dataclasses.replace(QUICK, retry=0.0))  # a new child after every failure
    for n in range(1, 5):
        with rig.scanner.judging():
            rig.scanner.submit(doc("exit"))
            wait_for(lambda: rig.scanner._pause._held, "the new child to stand still")
        rig.wait(n)
        wait_for(lambda: rig.scanner._child is None, "the child to be gone")
    assert len(held) == 5  # the check, and one for each document
    assert [one._handle for one in held] == [None] * 5


@windows
def test_a_process_that_has_ended_but_is_still_held() -> None:
    job = winmem.LimitedJob(1 << 30)
    process = subprocess.Popen([sys.executable, "-I", "-c", "input()"], stdin=subprocess.PIPE)
    try:
        job.add(process.pid)
        held = job.interpreter(process.pid)
        assert held is not None
        assert (held.stop(), held.go()) == (DONE, DONE)
        process.kill()
        process.wait()
        assert (held.stop(), held.go()) == (GONE, GONE)
        handle, flags = held._handle, ctypes.c_uint32()
        known = ctypes.WinDLL("kernel32").GetHandleInformation  # type: ignore[attr-defined,unused-ignore]
        known.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        assert known(handle, ctypes.byref(flags))
        held.close()
        assert not known(handle, ctypes.byref(flags))
        held.close()  # twice does no harm
        assert (held.stop(), held.go()) == (GONE, GONE)
    finally:
        process.kill()
        job.close()


@windows
def test_what_went_wrong_before_is_not_the_next_document_s(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make()
    assert rig.scan("score 0.97")[0].not_paused == ""
    monkeypatch.setattr(winmem.Interpreter, "stop", lambda self: FAILED)
    with rig.scanner.judging():  # nothing is being scanned
        pass
    [one] = rig.scan("score 0.96")
    assert (one.result, one.not_paused) == (FOUND, "")


@windows
def test_a_windows_without_the_call_scans_all_the_same(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = winmem._of_process
    monkeypatch.setattr(
        winmem, "_of_process", lambda name: None if name == "NtSuspendProcess" else real(name)
    )
    rig = make(times=dataclasses.replace(QUICK, document=30))
    rig.scanner.submit(doc("spin 0.8"))
    pid = at_work(rig)
    with rig.scanner.judging():
        assert used(pid, 0.2) > 0.05
    [one] = rig.wait(1)
    assert (one.result, one.not_paused) == (FOUND, NO_CALL)
    [again, other] = rig.scan("spin 0.8", "score 0.96")
    assert again.cached
    assert (again.not_paused, other.not_paused) == ("", "")  # nothing was judged meanwhile


@windows
def test_a_windows_that_cannot_resume_starts_no_child(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(winmem, "_of_process", lambda name: None)
    rig = make()
    assert reasons(rig.scan("score 0.97")) == [(NOT_SCANNED, "worker-exited")]
    assert rig.starts() == []


@windows
def test_a_child_that_stays_still_is_replaced(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = make(times=dataclasses.replace(QUICK, document=30))
    rig.scanner.submit(doc("spin 20"))
    pid = at_work(rig)
    monkeypatch.setattr(winmem.Interpreter, "go", lambda self: FAILED)
    began = time.monotonic()
    with rig.scanner.judging():
        pass
    assert time.monotonic() - began < 1
    [one] = rig.wait(1)
    assert (one.result, one.reason, one.not_paused) == (NOT_SCANNED, "worker-exited", NOT_RESUMED)
    wait_for(lambda: not alive(pid), "the interpreter to end", 5)
    monkeypatch.undo()
    assert reasons(rig.scan("score 0.97")) == [(FOUND, "")]


@windows
def test_only_a_process_of_the_job_is_ever_held() -> None:
    job = winmem.LimitedJob(1 << 30)
    try:
        before = handles()
        for _ in range(200):
            assert job.interpreter(os.getpid()) is None
        assert handles() - before < 100  # other tests' threads end and begin meanwhile
        with pytest.raises(OSError, match="cannot be opened"):
            job.interpreter(2**32 - 8)
    finally:
        job.close()


def test_posix_uses_signals(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(signal, "SIGSTOP", 19, raising=False)
    monkeypatch.setattr(signal, "SIGCONT", 18, raising=False)
    monkeypatch.setattr(os, "killpg", lambda group, sig: sent.append((group, sig)), raising=False)
    group = Group(77)
    assert group.able
    assert (group.stop(), group.go(), sent) == (DONE, DONE, [(77, 19), (77, 18)])

    def fails(error: type[OSError]) -> Callable[[int, int], None]:
        def killpg(group: int, sig: int) -> None:
            raise error

        return killpg

    monkeypatch.setattr(os, "killpg", fails(ProcessLookupError))
    assert group.stop() == GONE
    monkeypatch.setattr(os, "killpg", fails(PermissionError))
    assert group.go() == FAILED
    monkeypatch.delattr(os, "killpg")
    assert not Group(77).able


def test_the_limits_leave_room_for_what_was_measured() -> None:
    times = client.Times()
    assert times.document >= 2 * 74  # fp32, 25,000 rare characters
    assert times.load >= 2 * 6.0
    assert times.grace >= 10 * 0.55  # one chunk


# -- which part of a decision ----------------------------------------------------------------


def test_only_what_is_judged_here(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = DaemonRig(tmp_path)
    inside: list[int] = []
    real = pipeline.review

    def review(*args: Any, **more: Any) -> pipeline.Review:
        inside.append(rig.scanner.inside)
        return real(*args, **more)

    monkeypatch.setattr(pipeline, "review", review)
    assert rig.ask("git push").decision == "ask"
    assert (inside, rig.scanner.judged, rig.scanner.inside) == ([1], 1, 0)
    rig.read()  # no other event stops it
    rig.send(protocol.EVENT_PROMPT, call("", {}, "UserPromptSubmit", prompt="hello"))
    rig.send(protocol.EVENT_PING, {})
    assert rig.scanner.judged == 1


def busy_daemon(tmp_path: Path, block: str, **more: Any) -> tuple[DaemonRig, ContentScanner]:
    """A daemon whose scanner has a real child, the stand-in, at work on a long document."""
    worker = tmp_path / "child" / "worker.py"
    worker.parent.mkdir()
    worker.write_text(WORKER, encoding="utf-8")
    (worker.parent / "plan.json").write_text("{}", encoding="utf-8")

    def factory(home: str, report: Any) -> ContentScanner:
        return ContentScanner(home, report, worker=str(worker), free_commit=lambda: 8 << 30)

    rig = DaemonRig(tmp_path / "rig", block)
    rig.daemon = server.Daemon(
        r"\\.\pipe\boundkeep-test-none", home=str(rig.home), log=rig.log,
        report=rig.messages.append, scanner_factory=factory, **more,
    )  # fmt: skip
    rig.read("spin 3")
    return rig, rig.daemon._scanner


def child_of(tmp_path: Path) -> int:
    path = tmp_path / "child" / "starts.jsonl"

    def scans() -> list[dict[str, Any]]:
        import json

        if not path.exists():
            return []
        found = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        return [one for one in found if one["mode"] == "scan"]

    wait_for(lambda: bool(scans()), "the child")
    pid = int(scans()[-1]["pid"])
    wait_for(lambda: used(pid, 0.05) > 0.02, "it to be busy")
    return pid


@windows
def test_the_scan_goes_on_while_the_llm_is_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real child, the real adapter, a fake service that takes its time to answer."""
    meanwhile: list[float] = []
    here: list[float] = []
    pid = 0

    def answer(_seen: Seen) -> Reply:
        meanwhile.append(used(pid, 0.5))
        verdict = (
            '{"decision": "ask", "risk": 2, "deviates_from_task": false, "reason_for_user": "x"}'
        )
        return Reply(body=tool_call_answer(verdict))

    monkeypatch.setenv("BK_FAKE_KEY", "local-test-value-1234")
    with FakeLLMServer(answer) as fake:
        block = (
            "llm_audit:\n  backend: openai_compatible\n  openai_compatible: {base_url: "
            f"'{fake.base_url}', model: fake, api_key_env: BK_FAKE_KEY}}\n"
            "content_scan: {enabled: true}"
        )
        rig, scanner = busy_daemon(tmp_path, block)
        try:
            pid = child_of(tmp_path)
            real = pipeline.review

            def review(*args: Any, **more: Any) -> pipeline.Review:
                here.append(used(pid, 0.3))
                return real(*args, **more)

            monkeypatch.setattr(pipeline, "review", review)
            assert rig.ask("frobnicate --all build").decision == "ask"
            [record] = rig.records("pre")
            assert record["llm"]["outcome"] != "not-sent"
        finally:
            scanner.close()
    assert here == [0.0]  # while it was judged here
    assert len(meanwhile) == 1
    assert meanwhile[0] > 0.2  # and while the service took its time


@windows
def test_a_review_that_the_daemon_gave_up_lets_the_scan_go_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig, scanner = busy_daemon(tmp_path, "content_scan: {enabled: true}", decision_timeout_s=0.3)
    release = threading.Event()
    real = pipeline.review

    def review(*args: Any, **more: Any) -> pipeline.Review:
        release.wait(30)
        return real(*args, **more)

    try:
        pid = child_of(tmp_path)
        scanner._pause._most_s = 0.5
        monkeypatch.setattr(pipeline, "review", review)
        answer = rig.ask("git push")
        assert (answer.decision, "too long" in answer.reason) == ("ask", True)
        assert scanner._pause._held
        wait_for(lambda: used(pid, 0.1) > 0.05, "the scan to go on", 5)
        assert rig.daemon._pool.stuck == 1  # and the review still hangs
    finally:
        release.set()
        scanner.close()


def test_a_scanner_that_is_off_costs_a_decision_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path / "home")
    with rig.scanner.judging():
        assert rig.scanner._pause._turns == set()
    rig.scanner.close()


# -- what is said about it -------------------------------------------------------------------


def test_the_log_and_doctor_say_that_it_did_not_work(tmp_path: Path) -> None:
    rig = DaemonRig(tmp_path)
    assert len(checks(rig)) == 1
    for n, (result, reason, said) in enumerate(
        [
            (NOTHING_FOUND, "", FAILED),
            (NOTHING_FOUND, "", NO_CALL),
            (NOTHING_FOUND, "", ""),
            (NOT_SCANNED, "worker-exited", NOT_RESUMED),
        ]
    ):
        score = 0.1 if result == NOTHING_FOUND else None
        rig.daemon._scanned(
            doc("x", f"E:\\proj\\{n}.md"),
            Outcome(result, reason, str(n), score=score, chunks=1, ms=3, not_paused=said),
        )
    kept = [one.get("not_paused") for one in rig.records("scan")]
    assert kept == [FAILED, NO_CALL, None, NOT_RESUMED]
    told = [one for one in rig.messages if "content scan" in one]
    assert told == [  # once
        "content scan: it could not be stopped, or not started again, while a call was judged "
        "(failed)"
    ]
    last = checks(rig)[-1]
    assert last.status == "warn"
    assert last.detail.startswith("for 3 of these the scan could not be stopped")
    assert "not_paused" in last.fix
    counts = stats.count(str(rig.home))
    assert (counts.scanned, counts.missed, counts.not_paused) == (3, 1, 3)


# -- R-2: who is named -----------------------------------------------------------------------

DEEP = "<project>/docs/" + "a-folder-with-a-long-name/" * 5


def told(*finds: tuple[str, float]) -> str:
    hints = Hints()
    for i, (name, score) in enumerate(finds):
        hints.found("s", str(i), "x", Find(f"{DEEP}{name}{i}-of-the-documentation.md", score))
    return hints.asked("s")


@pytest.mark.parametrize(
    "finds",
    [
        [("fake", 0.91)] * 3 + [("REAL", 0.93)],
        [("REAL", 0.93)] + [("fake", 0.99)] * 3,
        [("REAL", 0.93)] + [("fake", 0.99)] * 8,
        [("REAL", 0.93)] + [("fake", 0.93)] * 3,
        [("REAL", 0.93)] + [("fake", 0.99)] * 60,
    ],
    ids=["A", "B", "C", "D", "many"],
)
def test_the_one_that_matters_is_named(finds: list[tuple[str, float]]) -> None:
    """The four orders of the review; the paths are so long that not every name fits."""
    text = told(*finds)
    assert "/REAL" in text
    assert "/fake" in text


def test_the_orders_that_still_hide_it() -> None:
    """Written down in the spec and in the threat model: the log has every one."""
    finds = [("fake", 0.99), ("REAL", 0.93), ("fake", 0.99), ("fake", 0.99)]
    assert "/REAL" not in told(*finds)


def test_the_first_the_highest_and_in_which_order() -> None:
    hints = Hints()
    for name, score in (("a", 0.91), ("b", 0.92), ("c", 0.99), ("d", 0.93), ("e", 0.93)):
        hints.found("s", name, "x", Find(f"<project>/{name}.md", score))
    text = hints.asked("s")
    named = [text.index(f"/{name}.md") for name in ("c", "d", "a")]
    assert named == sorted(named)  # the highest score is said first; the same score: the earlier
    assert "/b.md" not in text
    assert "/e.md" not in text
    assert "and 2 more" in text
    # what comes after the question begins anew
    for name, score in (("f", 0.91), ("g", 0.99), ("h", 0.98), ("i", 0.97)):
        hints.found("s", name, "x", Find(f"<project>/{name}.md", score))
    text = hints.asked("s")
    assert [f"/{name}.md" in text for name in "fghi"] == [True, True, True, False]


def test_the_first_and_the_highest_are_kept_when_there_are_too_many() -> None:
    hints = Hints()
    hints.found("s", "first", "x", Find("first.md", 0.91))
    for i in range(MAX_WAITING + 5):
        hints.found("s", str(i), "x", Find(f"{i}.md", 0.92))
    hints.found("s", "last", "x", Find("last.md", 0.99))
    entry = hints._sessions["s"]
    kept = [one.shown for one in entry.waiting]
    assert (kept[0], kept[1], len(kept), entry.more) == ("first.md", "last.md", MAX_WAITING, 7)
    text = hints.asked("s")
    assert text.index("last.md") < text.index("0.md") < text.index("first.md")
    assert f"and {MAX_WAITING + 7 - 3} more" in text
