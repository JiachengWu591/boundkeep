"""The fourth review of M8 (docs/reviews/M8-review-4.md, spec revision 82): what ``boundkeep
doctor`` says about documents that were not scanned because calls were judged all the time.

T-5: the word ``paused`` was explained in the ``fix`` of its line, and a ``fix`` is printed only
under a warning or a failure. A few documents that were held up are neither, so the reader saw the
word and no explanation. It is part of the line now. Nothing else that doctor prints has changed.

T-1: the explanation said that nothing is wrong with the scanner. A scanner that hangs is recorded
as ``paused`` too, for as long as calls are judged for half of the time or more; the words do not
promise any more.

(The two tests of T-6 are where their helpers are, in test_m8_x1_fixes3.py.)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from boundkeep import doctor
from boundkeep.doctor import FAIL, INFO, OK, WARN, Check
from boundkeep.policy import set_mode
from boundkeep.scan.document import NOT_SCANNED, NOTHING_FOUND, PAUSED, Outcome
from tests.helpers.scan import doc
from tests.unit.test_m8_daemon import Rig, checks

HEAD = "in the last 7 days (as far as the audit log goes back) "
MOSTLY = "most were not scanned, so no hint says nothing about them"
EXPLAINED = (
    ". 'paused' most often means that tool calls were judged one after the other without a "
    "break: the scan stands still while a call is judged, and goes on when the calls stop "
    "coming. It does not show by itself whether the scanner works: if documents are still not "
    "scanned once the calls have stopped, run 'boundkeep doctor' again and see what it says "
    "about the scanner"
)


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def record(rig: Rig, *reasons: str) -> None:
    """One ``scan`` record per word: a reason for a document that was not scanned, "" for one
    that was."""
    for n, reason in enumerate(reasons):
        document = doc("x", f"E:\\proj\\{n}.md")
        if reason:
            rig.daemon._scanned(document, Outcome(NOT_SCANNED, reason, str(n)))
        else:
            outcome = Outcome(NOTHING_FOUND, "", str(n), score=0.1, chunks=1, ms=3)
            rig.daemon._scanned(document, outcome)


def printed(
    told: list[Check],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    as_json: bool = False,
) -> tuple[int, str]:
    """What ``boundkeep doctor`` prints when these are its checks, and what it exits with."""
    monkeypatch.setattr(doctor, "run_checks", lambda *_a, **_more: told)
    capsys.readouterr()
    code = doctor.run(argparse.Namespace(project_dir=None, json=as_json))
    return code, capsys.readouterr().out


# -- T-5: the word is explained wherever it is printed ---------------------------------------


def test_paused_is_explained_on_a_line_that_is_no_warning(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record(rig, "", "", PAUSED)
    told = checks(rig, "running")
    assert [one.status for one in told] == [INFO, INFO]
    code, text = printed(told, monkeypatch, capsys)
    lines = text.splitlines()
    assert lines[1] == (
        "[info] content-scan: " + HEAD + "2 of 3 documents were scanned; not scanned: paused 1"
        + EXPLAINED
    )  # fmt: skip
    assert lines[2:] == ["", "All checks passed."]  # and no line with a fix
    assert code == 0
    assert text.count("'paused' most often means") == 1


def test_under_a_warning_it_is_on_the_line_too(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record(rig, "", PAUSED, PAUSED)
    last = checks(rig, "loading")[-1]
    assert last == Check(
        "content-scan",
        WARN,
        HEAD + "1 of 3 documents were scanned; not scanned: paused 2" + EXPLAINED,
        MOSTLY,
    )
    _code, text = printed([last], monkeypatch, capsys)
    assert text.splitlines()[:2] == [
        f"[WARN] content-scan: {last.detail}",
        f"       fix: {MOSTLY}",
    ]


def test_the_json_has_it_in_the_same_place(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record(rig, "", "", PAUSED)
    _code, text = printed(checks(rig, "running"), monkeypatch, capsys, as_json=True)
    last = json.loads(text)[-1]
    assert last["detail"].endswith("not scanned: paused 1" + EXPLAINED)
    assert (last["status"], last["fix"]) == (INFO, "")


# -- T-1: no promise about the scanner -------------------------------------------------------


@pytest.mark.parametrize("reasons", [("", "", PAUSED), (PAUSED, PAUSED, PAUSED)])
def test_what_is_said_about_paused_promises_nothing(rig: Rig, reasons: tuple[str, ...]) -> None:
    record(rig, *reasons)
    said = " ".join(f"{one.detail} {one.fix}" for one in checks(rig, "loading"))
    assert "nothing is wrong" not in said
    assert "most often" in said  # the usual cause, not the only one
    assert "It does not show by itself whether the scanner works" in said
    assert "run 'boundkeep doctor' again" in said  # what to do when it goes on
    assert "again and again" not in said  # nor is it called a failure of the scanner


# -- nothing else that doctor says has changed -----------------------------------------------


@pytest.mark.parametrize(
    ("reasons", "status", "detail", "fix"),
    [
        (("", ""), INFO, "2 of 2 documents were scanned", ""),
        (("", "", "timeout"), INFO, "2 of 3 documents were scanned; not scanned: timeout 1", ""),
        (
            ("", "low-memory", "low-memory", "queue-full"),
            WARN,
            "1 of 4 documents were scanned; not scanned: low-memory 2, queue-full 1",
            MOSTLY,
        ),
        (
            ("load-timeout", "load-timeout"),
            WARN,
            "0 of 2 documents were scanned; not scanned: load-timeout 2",
            MOSTLY,
        ),
    ],
)
def test_without_paused_the_line_is_what_it_was(
    rig: Rig, reasons: tuple[str, ...], status: str, detail: str, fix: str
) -> None:
    record(rig, *reasons)
    assert checks(rig, "running")[-1] == Check("content-scan", status, HEAD + detail, fix)


def test_paused_changes_its_own_line_and_no_other(rig: Rig, tmp_path: Path) -> None:
    other = Rig(tmp_path / "other")
    for one, reason in ((rig, PAUSED), (other, "timeout")):
        set_mode(str(one.policy), "audit-only")
        record(one, "", "", reason)
        # a scan that could not be stopped: one more line of this check
        late = Outcome(NOTHING_FOUND, "", "late", score=0.1, chunks=1, ms=3, not_paused="failed")
        one.daemon._scanned(doc("x", "E:\\proj\\late.md"), late)
    with_paused, without = checks(rig, "running"), checks(other, "running")
    assert len(with_paused) == len(without) == 4  # the state, audit-only, the 7 days, not_paused
    assert [one for one in with_paused if "7 days" not in one.detail] == [
        one for one in without if "7 days" not in one.detail
    ]
    [mine] = [one for one in with_paused if "7 days" in one.detail]
    [theirs] = [one for one in without if "7 days" in one.detail]
    assert mine.detail == theirs.detail.replace("timeout 1", "paused 1") + EXPLAINED
    assert (mine.status, mine.fix) == (theirs.status, theirs.fix)


def test_only_a_warning_or_a_failure_prints_its_fix(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The rule of printing is the one it was: the explanation is shown because it is part of
    its line, not because any ``fix`` is printed more often."""
    told = [
        Check("a", OK, "fine", "not printed"),
        Check("b", INFO, "to know", "not printed either"),
        Check("c", WARN, "look", "do this"),
        Check("d", FAIL, "broken", "do that"),
        Check("e", WARN, "look again"),
    ]
    code, text = printed(told, monkeypatch, capsys)
    assert text.splitlines() == [
        "[ OK ] a: fine",
        "[info] b: to know",
        "[WARN] c: look",
        "       fix: do this",
        "[FAIL] d: broken",
        "       fix: do that",
        "[WARN] e: look again",
        "",
        "1 problem(s), 2 warning(s).",
    ]
    assert code == 1
