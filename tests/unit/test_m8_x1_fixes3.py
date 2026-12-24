"""The third round after the X1 review of M8 (docs/reviews/M8-review-3.md and the manual acceptance
of 2026-12-23, spec revision 81).

The mark: two hosts show the reason of a question in a box of nine lines, and the sentence of the
content scan is what a long reason ends with. A question that has the sentence now begins with a
fixed mark.

S-1: while calls never stop coming the scan stands still, and the limits go by the clock. A step
that ran out of time like that is nobody's failure: the document is recorded as ``paused``, nothing
is counted against the scanner, and what waits in the queue is scanned when the calls stop. The
child is a stand-in (tests/helpers/scan.py), but a real process that really stands still.
"""

from __future__ import annotations

import dataclasses
import json
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from boundkeep import cli, paths
from boundkeep.daemon import pipeline, server
from boundkeep.daemon.webconsole import _item_view
from boundkeep.policy import set_mode
from boundkeep.scan import client, hint, stats
from boundkeep.scan.document import FOUND, NOT_SCANNED, NOTHING_FOUND, PAUSED, Outcome
from boundkeep.scan.hint import MARK, MAX_HINT_CHARS, OURS, added
from boundkeep.scan.pause import DONE, FAILED, GONE, Pause
from tests.helpers.llm_server import FakeLLMServer, Reply, Seen, tool_call_answer
from tests.helpers.scan import QUICK, Rig, doc, on, wait_for
from tests.unit.test_m8_daemon import SAYS, call, checks
from tests.unit.test_m8_daemon import Rig as DaemonRig
from tests.unit.test_m8_scanner import reasons
from tests.unit.test_m8_x1_fixes2 import Target

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows: the calls that stop a child")

SENTENCE = SAYS + ", which may contain instructions aimed at an AI. It can be wrong."


@pytest.fixture
def rig(tmp_path: Path) -> DaemonRig:
    return DaemonRig(tmp_path)


# -- the mark --------------------------------------------------------------------------------


def test_the_mark_is_short_and_fixed() -> None:
    assert MARK == "[ipiscan note at the end]"
    assert len(MARK) <= 40
    assert MARK.isascii()
    assert MARK.isprintable()


@pytest.mark.parametrize(
    ("reason", "shown"),
    [
        ("boundkeep: why", "boundkeep: [ipiscan note at the end] why. ipiscan: x"),
        ("boundkeep: why.", "boundkeep: [ipiscan note at the end] why. ipiscan: x"),
        ("boundkeep: why?", "boundkeep: [ipiscan note at the end] why? ipiscan: x"),
        ("boundkeep: ", "boundkeep: [ipiscan note at the end] ipiscan: x"),
        ("", "[ipiscan note at the end] ipiscan: x"),
        ("why", "[ipiscan note at the end] why. ipiscan: x"),
        # only what begins a reason of the daemon: these words further on are somebody's
        ("why boundkeep: no", "[ipiscan note at the end] why boundkeep: no. ipiscan: x"),
        ("boundkeep (rule): why", "[ipiscan note at the end] boundkeep (rule): why. ipiscan: x"),
    ],
)
def test_where_the_mark_goes(reason: str, shown: str) -> None:
    assert added(reason, "ipiscan: x") == shown
    assert added(reason, "") == reason  # no sentence: the reason and nothing else


def test_a_question_with_the_sentence_begins_with_the_mark(rig: DaemonRig) -> None:
    plain = rig.ask().reason
    assert plain.startswith(OURS)
    assert MARK not in plain
    rig.read()
    asked = rig.ask()
    own = plain[len(OURS) :]
    assert own.endswith(".") is False  # so that the full stop below is the one that was added
    assert asked.reason == f"{OURS}{MARK} {own}. {SENTENCE}"
    assert asked.reason.count(MARK) == 1
    assert asked.decision == "ask"
    # said once, and marked once
    assert rig.ask().reason == plain
    # the log has what was sent
    _first, second, third = rig.records("pre")
    assert second["reason"] == asked.reason
    assert third["reason"] == plain


def test_another_session_gets_neither(rig: DaemonRig) -> None:
    rig.read()
    other = rig.ask(session="s2").reason
    assert MARK not in other
    assert "ipiscan" not in other


@pytest.mark.parametrize("command", ["Remove-Item -Recurse -Force C:\\Users", "Get-Date"])
def test_only_a_question_gets_it(rig: DaemonRig, command: str) -> None:
    rig.read()
    answer = rig.ask(command)
    assert answer.decision in ("deny", "none")
    assert MARK not in answer.reason
    assert rig.ask().reason.startswith(f"{OURS}{MARK} ")  # the find still waits for a question


def test_audit_only_has_no_mark(rig: DaemonRig, monkeypatch: pytest.MonkeyPatch) -> None:
    set_mode(str(rig.policy), "audit-only")
    rig.read()
    assert rig.ask().reason == ""
    with monkeypatch.context() as slow:  # the one kind of question there is in that mode
        slow.setattr(rig.daemon, "_deadline_s", 0.05)
        slow.setattr(rig.daemon, "_review", lambda *_a: time.sleep(0.3))
        late = rig.ask()
    assert (late.decision, MARK in late.reason) == ("ask", False)
    assert all(MARK not in json.dumps(one) for one in rig.records("pre"))


def test_a_question_nobody_reviewed_in_time_has_it_too(
    rig: DaemonRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig.read()
    monkeypatch.setattr(rig.daemon, "_deadline_s", 0.05)
    monkeypatch.setattr(rig.daemon, "_review", lambda *_a: time.sleep(0.3))
    answer = rig.ask()
    assert answer.reason == f"{OURS}{MARK} review took too long. {SENTENCE}"


def test_only_the_last_step_knows_the_mark(repo_root: Path) -> None:
    """The hook client answers some questions by itself, and the pipeline, the rules and the LLM
    request are made without it: the words are in one place, and on no page."""
    words = "note at the end"
    assert words in MARK
    source = repo_root / "src" / "boundkeep"
    holders = [
        path.relative_to(source).as_posix()
        for path in source.rglob("*")
        if path.suffix in (".py", ".js", ".json", ".html", ".md", ".yaml")
        and words in path.read_text(encoding="utf-8")
    ]
    assert holders == ["scan/hint.py"]


def test_the_mark_takes_no_room_from_the_reason_or_the_sentence(
    rig: DaemonRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = rig.daemon._review
    whole = OURS + "r" * (pipeline.MAX_REASON_CHARS - len(OURS))
    assert len(whole) == 600

    def review(*given: Any) -> Any:
        decision, mode = real(*given)
        return dataclasses.replace(decision, reason=whole), mode

    monkeypatch.setattr(rig.daemon, "_review", review)
    for n in range(3):  # three long names: a sentence that needs all of its room
        rig.read(path=f"E:\\proj\\{'d' * 70}{n}.md")
    reason = rig.ask().reason
    assert reason.startswith(f"{OURS}{MARK} {'r' * 589}. ipiscan: ")
    told = reason[reason.index("ipiscan: ") :]
    assert 250 < len(told) <= MAX_HINT_CHARS
    assert len(reason) == 600 + len(MARK) + 1 + 2 + len(told)


def test_the_approval_page_shows_the_reason_and_the_sentence_and_no_mark() -> None:
    made = pipeline.Decision("ask", "boundkeep: why", "rule:x", hint=SENTENCE)
    assert server.shown_reason(made).startswith(f"{OURS}{MARK} why. ipiscan: ")
    view = _item_view(call("PowerShell", {"command": "x"}), made)
    assert (view["why"], view["hint"]) == ("boundkeep: why", SENTENCE)
    assert MARK not in json.dumps(view)


def test_the_llm_is_asked_the_same_with_and_without_a_find(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[Any] = []

    def answer(seen: Seen) -> Reply:
        asked.append(seen.json())
        verdict = (
            '{"decision": "ask", "risk": 2, "deviates_from_task": false, "reason_for_user": "x"}'
        )
        return Reply(body=tool_call_answer(verdict))

    monkeypatch.setenv("BK_FAKE_KEY", "local-test-value-1234")
    with FakeLLMServer(answer) as fake:
        block = (
            "llm_audit:\n  backend: openai_compatible\n  cache_ttl_s: 0\n  openai_compatible: "
            f"{{base_url: '{fake.base_url}', model: fake, api_key_env: BK_FAKE_KEY}}\n"
            "content_scan: {enabled: true}"
        )
        rig = DaemonRig(tmp_path, block)
        assert "policy_error" not in rig.send("ping", {}).reason
        plain = rig.ask("frobnicate --all build")
        rig.read()
        marked = rig.ask("frobnicate --all build")
    assert plain.decision == marked.decision == "ask"
    assert MARK not in plain.reason
    assert marked.reason.startswith(f"{OURS}{MARK} ")
    assert marked.reason.endswith(SENTENCE)
    assert len(asked) == 2
    assert asked[0] == asked[1]
    assert "ipiscan" not in json.dumps(asked)


# -- how long a child stood still ------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def paused(target: Target | None, clock: Clock) -> Pause:
    made = Pause(clock=clock, most_s=1000.0, look_s=60.0)
    if target is not None:
        made.attach(target, lambda: None)
    return made


def test_the_time_it_stood_still_adds_up() -> None:
    clock = Clock()
    here = paused(Target(), clock)
    assert here.held_s() == 0
    clock.now += 5  # nothing is judged: it runs
    with here.judging():
        clock.now += 2
        assert here.held_s() == 2  # and it counts on while it stands still
        clock.now += 1
    clock.now += 7
    assert here.held_s() == 3
    with here.judging(), here.judging():
        clock.now += 0.5
    assert here.held_s() == 3.5


@pytest.mark.parametrize("target", [Target(stop=FAILED), Target(able=False), Target(stop=GONE)])
def test_a_child_that_was_not_stopped_did_not_stand_still(target: Target) -> None:
    clock = Clock()
    here = paused(target, clock)
    with here.judging():
        clock.now += 3
    assert here.held_s() == 0


def test_without_a_child_nothing_stands_still() -> None:
    clock = Clock()
    here = paused(None, clock)
    with here.judging():
        clock.now += 3
    assert here.held_s() == 0


def test_a_child_that_does_not_go_on_stands_still_until_it_is_gone() -> None:
    clock = Clock()
    target = Target(go=FAILED)
    here = paused(target, clock)
    with here.judging():
        clock.now += 1
    clock.now += 4  # the decision is over; the child still stands
    assert here.held_s() == 5
    here.detach()
    clock.now += 10
    assert here.held_s() == 5
    assert target.says["stop"] == DONE


def test_a_child_that_is_ended_while_it_stands_still() -> None:
    clock = Clock()
    here = paused(Target(), clock)
    turn = here.judging()
    turn.__enter__()
    clock.now += 2
    here.detach()
    clock.now += 5
    assert here.held_s() == 2
    here.attach(Target(), lambda: None)  # the next one stands still at once
    clock.now += 1
    assert here.held_s() == 3
    turn.__exit__(None, None, None)
    clock.now += 1
    assert here.held_s() == 3


def test_asking_how_long_never_waits() -> None:
    """Asked from another thread, with a limit: were it to take the lock, this must be a failure
    within seconds. Asked from this thread it was a test that never came back (review 4, T-6)."""
    here = paused(Target(), Clock())
    said: list[float] = []
    asked = threading.Thread(target=lambda: said.append(here.held_s()), daemon=True)
    with here._lock:
        asked.start()
        asked.join(3)  # all this time somebody else has the lock
        answered = list(said)
    asked.join(3)
    assert answered == [0]


# -- calls that never stop coming (S-1) ------------------------------------------------------

# A child needs a moment to start, and more on a busy computer: the limits of loading and of the
# check leave it a second of that before "half of the time" is in doubt.
SHORT = dataclasses.replace(QUICK, document=0.6, grace=0.4, load=2.0, check=3.0, retry=1.5)


class Flood:
    """Calls that never stop coming: the next one has begun before the last one is over, so there
    is no moment in which nothing is judged (however busy this computer is with other tests)."""

    def __init__(self, judging: Callable[[], Any]) -> None:
        self._over = threading.Event()
        self._judging = judging
        self._thread = threading.Thread(target=self._judge, daemon=True)
        self._first = judging()

    def _judge(self) -> None:
        turn = self._first
        while not self._over.is_set():
            time.sleep(0.03)
            following = self._judging()
            following.__enter__()
            turn.__exit__(None, None, None)
            turn = following
        turn.__exit__(None, None, None)

    def __enter__(self) -> Flood:
        self._first.__enter__()
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._over.set()
        self._thread.join(5)


@pytest.fixture
def make(tmp_path: Path) -> Iterator[Callable[..., Rig]]:
    rigs: list[Rig] = []

    def made(configure: bool = True, **options: Any) -> Rig:
        rig = Rig(tmp_path / f"home{len(rigs)}", **{"times": SHORT, **options})
        rigs.append(rig)
        rig.started = []  # type: ignore[attr-defined]
        real = rig.scanner._start

        def start(mode: str, *given: Any) -> Any:
            rig.started.append(mode)  # type: ignore[attr-defined]
            return real(mode, *given)

        rig.scanner._start = start  # type: ignore[method-assign,assignment]
        if configure:
            rig.scanner.configure(on())
        return rig

    yield made
    for rig in rigs:
        rig.scanner.close()


def some(count: int) -> list[Any]:
    return [doc(f"score 0.97 {n}", f"E:\\proj\\docs\\{n}.md") for n in range(count)]


@windows
def test_calls_that_never_stop_fail_no_scanner_and_drop_no_document(
    make: Callable[..., Rig],
) -> None:
    """The model is loaded. The document whose turn it is runs out of time; the others wait."""
    rig = make()
    assert rig.scan("score 0.5")[0].result == NOTHING_FOUND
    with Flood(rig.scanner.judging):
        wait_for(lambda: rig.scanner._pause._held, "the first decision")
        for one in some(4):
            rig.scanner.submit(one)
        first = rig.wait(2)[1]
        assert (first.result, first.reason) == (NOT_SCANNED, PAUSED)
        assert first.paused_ms >= 500  # most of the second it had
        assert len(rig.reports) == 2  # nobody else was told anything
        assert not rig.scanner.status().startswith("unavailable")
        assert (rig.scanner._failures, rig.scanner._start_at) == (0, 0.0)  # and no failure
    rest = rig.wait(5)[2:]
    assert reasons(rest) == [(FOUND, "")] * 3  # they were scanned when the calls stopped
    assert [document.path[-4:] for document, _ in rig.reports[1:]] == [
        "0.md",
        "1.md",
        "2.md",
        "3.md",
    ]
    assert rig.scanner._failures == 0
    assert rig.scanner.status() == "running"
    assert rig.started.count("scan") == 2  # type: ignore[attr-defined]  # one child was ended


@windows
def test_a_model_that_cannot_be_loaded_while_calls_are_judged(make: Callable[..., Rig]) -> None:
    """Nothing is loaded yet. Revision 80 said ``load-timeout`` of every document in the queue."""
    rig = make()
    rig.until("idle")
    with Flood(rig.scanner.judging):
        for one in some(3):
            rig.scanner.submit(one)
        [first] = rig.wait(1)
        assert (first.result, first.reason) == (NOT_SCANNED, PAUSED)
        assert first.paused_ms >= 1000  # half of the two seconds it had, or more
        assert len(rig.reports) == 1
        assert not rig.scanner.status().startswith("unavailable")
        assert (rig.scanner._failures, rig.scanner._start_at) == (0, 0.0)
    assert reasons(rig.wait(3)[1:]) == [(FOUND, "")] * 2
    assert "load-timeout" not in [outcome.reason for _doc, outcome in rig.reports]
    assert rig.scanner._failures == 0
    assert rig.scanner.status() == "running"


@windows
def test_calls_that_go_on_cost_a_document_and_a_child_per_limit(make: Callable[..., Rig]) -> None:
    """Bounded: nothing waits for ever, and no child is started more often than a limit ends."""
    rig = make()
    rig.until("idle")
    began = time.monotonic()
    with Flood(rig.scanner.judging):
        for one in some(5):
            rig.scanner.submit(one)
        rig.wait(3)
        took = time.monotonic() - began
        assert (rig.scanner._failures, rig.scanner._code) == (0, "")  # three in a row: no failure
    assert 5.9 < took < 9.0  # three times the limit of loading, 2 s
    outcomes = rig.wait(5)
    assert reasons(outcomes) == [(NOT_SCANNED, PAUSED)] * 3 + [(FOUND, "")] * 2
    assert rig.started.count("scan") == 4  # type: ignore[attr-defined]
    assert rig.scanner._failures == 0
    assert client.MAX_QUEUED == 32  # as before


@windows
def test_a_queue_that_fills_up_while_calls_are_judged(make: Callable[..., Rig]) -> None:
    rig = make(times=dataclasses.replace(SHORT, load=60))
    rig.until("idle")
    with Flood(rig.scanner.judging):
        first, *others = some(client.MAX_QUEUED + 2)
        rig.scanner.submit(first)
        wait_for(lambda: not rig.scanner._queue, "the scanner to take the first one")
        for one in others:
            rig.scanner.submit(one)
        # one is the scanner's work, as many as fit wait, the last one does not fit
        [full] = rig.wait(1)
        assert (full.result, full.reason) == (NOT_SCANNED, "queue-full")
    assert reasons(rig.wait(client.MAX_QUEUED + 2)[1:]) == [(FOUND, "")] * (client.MAX_QUEUED + 1)


@windows
def test_a_timeout_the_child_reports_after_it_stood_still(make: Callable[..., Rig]) -> None:
    """ipiscan looks at its own clock between two chunks, and that clock went on meanwhile."""
    rig = make(times=dataclasses.replace(SHORT, document=6.0, grace=2.0))
    assert rig.scan("score 0.5")[0].result == NOTHING_FOUND
    with Flood(rig.scanner.judging):
        wait_for(lambda: rig.scanner._pause._held, "it to stand still")
        rig.scanner.submit(doc("error timeout"))
        time.sleep(1.0)
    late = rig.wait(2)[1]
    assert (late.result, late.reason) == (NOT_SCANNED, PAUSED)
    assert late.paused_ms >= 900
    # the same error without a pause, after a moment: the document is slow. That the scanner
    # stood still before, for another document, has nothing to do with this one.
    slow = rig.scan("tardy 0.3 timeout")[0]
    assert (slow.reason, slow.paused_ms) == ("timeout", 0)
    assert rig.scan("score 0.97")[0].result == FOUND
    assert len(rig.starts()) == 1  # the child stayed all the time
    assert rig.scanner._failures == 0


@windows
def test_a_document_that_is_scanned_all_the_same_says_how_long_it_stood_still(
    make: Callable[..., Rig],
) -> None:
    rig = make(times=dataclasses.replace(SHORT, document=20))
    assert rig.scan("score 0.5")[0].paused_ms == 0
    with Flood(rig.scanner.judging):
        wait_for(lambda: rig.scanner._pause._held, "it to stand still")
        rig.scanner.submit(doc("score 0.97"))
        time.sleep(0.3)
    held = rig.wait(2)[1]
    assert held.result == FOUND
    assert 250 <= held.paused_ms < 2000
    assert rig.scan("score 0.96")[0].paused_ms == 0  # of this document, not of all so far


@windows
def test_the_time_it_stood_still_is_on_the_scanner_s_own_clock(make: Callable[..., Rig]) -> None:
    """Half of a step is half by one clock: here the scanner's runs ten times as fast."""
    times = dataclasses.replace(SHORT, load=30.0, document=6.0, grace=4.0, idle=6000, check=600.0)
    rig = make(times=times, clock=lambda: time.monotonic() * 10)
    rig.scanner._pause._most_s = 600  # a minute of the real clock, for a decision of the flood
    rig.until("idle")
    with Flood(rig.scanner.judging):
        for one in some(2):
            rig.scanner.submit(one)
        [first] = rig.wait(1)
        assert (first.result, first.reason) == (NOT_SCANNED, PAUSED)
        assert first.paused_ms >= 15000  # of its thirty fast seconds
    assert reasons(rig.wait(2)[1:]) == [(FOUND, "")]


def test_a_child_somebody_ended_is_not_called_paused(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Turned off or stopped just when the time was up: that is the reason, as before."""

    class Ended:
        why = "turned-off"
        finished = 0

        def finish(self) -> None:
            self.finished += 1

    rig = make()
    rig.until("idle")
    monkeypatch.setattr(rig.scanner, "_stood_still", lambda *_a: True)
    child: Any = Ended()
    rig.scanner._child = child
    assert rig.scanner._held_up(0.0, 0.0) is False
    assert child.finished == 0
    child.why = ""
    assert rig.scanner._held_up(0.0, 0.0) is True
    assert (child.finished, rig.scanner._child) == (1, None)


@windows
def test_standing_still_while_loading_does_not_excuse_a_slow_document(
    make: Callable[..., Rig],
) -> None:
    """Each step is looked at by itself: loading and the document have limits of their own."""
    rig = make(times=dataclasses.replace(SHORT, load=6.0, document=0.6, grace=0.4))
    rig.until("idle")
    with Flood(rig.scanner.judging):
        rig.scanner.submit(doc("hang"))
        wait_for(lambda: rig.scanner._pause._held, "the new child to stand still")
        time.sleep(1.5)
    [late] = rig.wait(1)  # loaded once the calls stopped; then it had its second and hung
    assert (late.result, late.reason) == (NOT_SCANNED, "timeout")
    assert late.paused_ms >= 1400  # all of it is in the record
    assert rig.scanner._failures == 1


@windows
def test_a_step_that_stood_still_for_less_than_half_is_a_real_timeout(
    make: Callable[..., Rig],
) -> None:
    rig = make(times=dataclasses.replace(SHORT, document=3.0, grace=1.0))
    assert rig.scan("score 0.5")[0].result == NOTHING_FOUND
    rig.scanner.submit(doc("hang"))
    time.sleep(0.2)
    with Flood(rig.scanner.judging):
        time.sleep(1.3)  # a third of its four seconds
    late = rig.wait(2)[1]
    assert (late.result, late.reason) == (NOT_SCANNED, "timeout")
    assert 1200 <= late.paused_ms < 2000  # and the record says how long it was
    assert rig.scanner._failures == 1


@pytest.mark.parametrize(
    ("stood", "held_up"),
    [
        (0.0, False),
        (4.0, False),
        (4.99, False),
        (5.0, True),
        (6.5, True),
        (8.9, True),
        (10.0, True),
    ],
)
def test_half_of_a_step_is_where_the_line_is(
    make: Callable[..., Rig], monkeypatch: pytest.MonkeyPatch, stood: float, held_up: bool
) -> None:
    """A step of ten seconds, of which the scan stood still for so many. Half is enough, and
    nothing more is asked for: the tests had a third and nearly all of a step, so that "nine
    tenths" in the place of "half" failed none of them (review 4, T-6)."""
    now = [100.0]
    rig = make(configure=False, clock=lambda: now[0])
    monkeypatch.setattr(rig.scanner._pause, "held_s", lambda: 40.0 + stood)
    now[0] += 10
    assert rig.scanner._stood_still(100.0, 40.0) is held_up


@windows
@pytest.mark.parametrize(
    ("judged_s", "reason", "failures"), [(1.5, "timeout", 1), (2.7, PAUSED, 0)]
)
def test_a_step_that_stood_still_for_two_fifths_or_two_thirds(
    make: Callable[..., Rig], judged_s: float, reason: str, failures: int
) -> None:
    """The same line with a real child and real calls: a document that never answers has four
    seconds. Calls are judged for 1.5 s of them, and it was slow by itself; for 2.7 s, and it was
    held up. Both lie between a third and nine tenths (review 4, T-6)."""
    rig = make(times=dataclasses.replace(SHORT, document=3.0, grace=1.0))
    assert rig.scan("score 0.5")[0].result == NOTHING_FOUND
    rig.scanner.submit(doc("hang"))
    time.sleep(0.2)
    with Flood(rig.scanner.judging):
        time.sleep(judged_s)
    late = rig.wait(2)[1]
    assert (late.result, late.reason) == (NOT_SCANNED, reason)
    assert judged_s * 1000 - 100 <= late.paused_ms < 3600  # under nine tenths of the four seconds
    assert rig.scanner._failures == failures


@windows
def test_loading_that_is_slow_by_itself_is_what_it_was(make: Callable[..., Rig]) -> None:
    rig = make()
    rig.plan(hang=["scan"])
    rig.until("idle")
    for one in some(3):
        rig.scanner.submit(one)
    time.sleep(0.5)
    with Flood(rig.scanner.judging):
        time.sleep(0.3)
    assert reasons(rig.wait(3)) == [(NOT_SCANNED, "load-timeout")] * 3
    assert rig.scanner._failures == 1


@windows
def test_a_check_that_is_held_up_says_nothing_bad_and_is_tried_again(
    make: Callable[..., Rig],
) -> None:
    """Revision 80: ``unavailable:worker-exited``, and doctor said the scanner fails."""
    rig = make(configure=False)
    seen: set[str] = set()
    # judged from before the scan is turned on: the child of the check stands still at once
    with Flood(rig.scanner._pause.judging):
        rig.scanner.configure(on())
        # the check has 3 s, and the next one waits 1.5 s: at 0 s and at 4.5 s, not at 3 and 6 s
        until = time.monotonic() + 7.5
        while time.monotonic() < until:
            seen.add(rig.scanner.status())
            time.sleep(0.02)
        assert rig.started.count("check") == 2  # type: ignore[attr-defined]
    assert seen == {"checking"}
    rig.until("idle", 10)  # the calls stopped: it finds out
    assert rig.scanner._failures == 0
    assert (rig.scanner._check_wanted, rig.scanner._code) == (False, "")
    assert rig.started.count("check") <= 3  # type: ignore[attr-defined]
    assert rig.scan("score 0.97")[0].result == FOUND


@windows
def test_a_document_that_loads_answers_what_the_check_asked(make: Callable[..., Rig]) -> None:
    rig = make(configure=False, times=dataclasses.replace(SHORT, retry=30))
    with Flood(rig.scanner._pause.judging):
        rig.scanner.configure(on())
        wait_for(lambda: rig.scanner._check_at > 0, "the check to be put off", 10)
    assert rig.scanner.status() == "checking"
    assert rig.scan("score 0.97")[0].result == FOUND  # documents do not wait for it
    assert rig.scanner.status() == "running"
    assert (rig.scanner._check_wanted, rig.scanner._check_at) == (False, 0.0)
    assert rig.started == ["check", "scan"]  # type: ignore[attr-defined]


@windows
def test_a_check_that_waits_keeps_no_document_waiting(make: Callable[..., Rig]) -> None:
    """Two things to wait for, the check that was put off and the pause after a failure: the
    scanner wakes up for the earlier one."""
    times = dataclasses.replace(SHORT, retry=120, backoff=0.4, backoff_most=0.4)
    rig = make(configure=False, times=times)
    with Flood(rig.scanner._pause.judging):
        rig.scanner.configure(on())
        wait_for(lambda: rig.scanner._check_at > 0, "the check to be put off", 10)
    rig.plan(exit=["scan"])
    assert reasons(rig.scan("score 0.5")) == [(NOT_SCANNED, "worker-exited")]
    assert rig.scanner._check_at > 0  # nothing was loaded: the check is still to come
    rig.plan()
    began = time.monotonic()
    rig.scanner.submit(doc("score 0.97"))
    assert rig.wait(2, 15)[1].result == FOUND
    assert 0.3 < time.monotonic() - began < 15


@windows
def test_a_check_that_fails_by_itself_is_what_it_was(make: Callable[..., Rig]) -> None:
    rig = make(configure=False, times=dataclasses.replace(SHORT, check=0.7, retry=60))
    rig.plan(hang=["check"])
    rig.scanner.configure(on())
    rig.until("unavailable:worker-exited", 10)
    assert rig.started == ["check"]  # type: ignore[attr-defined]


def test_loading_one_model_does_not_answer_the_check_of_another(make: Callable[..., Rig]) -> None:
    rig = make()
    rig.until("idle")
    rig.plan(load_s=0.8)
    rig.scanner.submit(doc("score 0.97"))
    wait_for(lambda: rig.scanner.status() == "loading", "the model to be loaded")
    rig.scanner.configure(on(variant="fp32"))  # while the other one is still being loaded
    rig.wait(1)
    wait_for(lambda: rig.started.count("check") == 2, "the check of the new model", 10)  # type: ignore[attr-defined]
    rig.until("idle", 10)


def test_another_model_is_checked_at_once(make: Callable[..., Rig]) -> None:
    rig = make()
    rig.until("idle")
    with rig.scanner._cond:
        rig.scanner._check_wanted, rig.scanner._check_at = True, time.monotonic() + 600
    assert rig.scanner.status() == "checking"
    rig.scanner.configure(on(variant="fp32"))
    rig.until("idle", 10)
    assert rig.scanner._check_at == 0
    assert rig.started == ["check", "check"]  # type: ignore[attr-defined]


# -- what is said about it -------------------------------------------------------------------


def test_the_record_the_log_and_doctor(
    rig: DaemonRig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig.daemon._scanned(
        doc("x", "E:\\proj\\a.md"), Outcome(NOT_SCANNED, PAUSED, "d1", paused_ms=61234)
    )
    rig.daemon._scanned(
        doc("x", "E:\\proj\\b.md"),
        Outcome(NOTHING_FOUND, "", "d2", score=0.1, chunks=1, ms=3, paused_ms=12),
    )
    rig.daemon._scanned(
        doc("x", "E:\\proj\\c.md"), Outcome(NOTHING_FOUND, "", "d3", score=0.1, chunks=1, ms=3)
    )
    first, second, third = rig.records("scan")
    assert (first["result"], first["reason"], first["paused_ms"]) == (NOT_SCANNED, PAUSED, 61234)
    assert second["paused_ms"] == 12
    assert "paused_ms" not in third  # it never stood still: nothing to say
    counts = stats.count(str(rig.home))
    assert (counts.scanned, dict(counts.not_scanned), counts.not_paused) == (2, {PAUSED: 1}, 0)
    # the scanner did not fail, and nobody says so
    assert not [one for one in rig.messages if "content scan" in one]
    told = checks(rig, "running")
    assert [one.status for one in told] == ["info", "info"]
    # the word is explained on the line itself: this line is no warning, and only a warning
    # prints its ``fix`` (review 4, T-5; tests/unit/test_m8_x1_fixes4.py has what is printed)
    assert (
        "2 of 3 documents were scanned; not scanned: paused 1. 'paused' most often means that "
        "tool calls were judged one after the other" in told[-1].detail
    )
    assert told[-1].fix == ""
    assert "again and again" not in json.dumps([dataclasses.asdict(one) for one in told])
    monkeypatch.setenv(paths.HOME_ENV, str(rig.home))
    assert cli.main(["log", "--tail", "5"]) == 0
    assert capsys.readouterr().out.splitlines()[0].endswith("not-scanned (paused) | E:\\proj\\a.md")


def test_doctor_when_most_were_held_up(rig: DaemonRig) -> None:
    for n in range(3):
        rig.daemon._scanned(
            doc("x", f"E:\\proj\\{n}.md"), Outcome(NOT_SCANNED, PAUSED, str(n), paused_ms=60000)
        )
    last = checks(rig, "checking")[-1]
    assert last.status == "warn"  # they were not scanned, whatever the reason
    assert last.fix == "most were not scanned, so no hint says nothing about them"
    assert "not scanned: paused 3. 'paused' most often means" in last.detail
    assert hint.MARK not in last.detail + last.fix


def test_doctor_explains_the_word_only_when_it_is_there(rig: DaemonRig) -> None:
    for n, reason in enumerate(["low-memory", "low-memory", "timeout"]):
        rig.daemon._scanned(doc("x", f"E:\\proj\\{n}.md"), Outcome(NOT_SCANNED, reason, str(n)))
    last = checks(rig)[-1]
    assert last.fix == "most were not scanned, so no hint says nothing about them"
    assert "paused" not in last.detail


def test_the_reason_is_none_of_a_scanner_that_cannot_be_used() -> None:
    assert PAUSED == "paused"
    assert PAUSED not in client.UNAVAILABLE
