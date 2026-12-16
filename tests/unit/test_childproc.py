"""Programs that boundkeep runs for a short answer keep their time limit, children and all (spec
revision 73): found when ``boundkeep doctor`` hung in the check of the published 0.2.0, where
``claude`` was a version manager's shim whose child did not end.

The stand-in is a Python program that starts a child holding the same output; real processes, and
limits far below the child's 30 seconds, so a wait for the child cannot be mistaken for a slow
machine."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from boundkeep import childproc, doctor, hookcmd

CHILD_S = 30
WELL_BEFORE_S = 20  # the limit, killing the tree (up to 10 s) and starting two interpreters

# argv: where the child writes its pid, how long the program itself stays
STAND_IN = f"""
import pathlib, subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep({CHILD_S})"])
pathlib.Path(sys.argv[1]).write_text(str(child.pid))
print("1.2.3 (stand-in)", flush=True)
time.sleep(float(sys.argv[2]))
"""


def alive(pid: int) -> bool:
    if sys.platform == "win32":
        done = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, check=False
        )
        return str(pid).encode() in done.stdout
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    stat = Path(f"/proc/{pid}/stat")
    return not stat.exists() or stat.read_text("utf-8").rsplit(")", 1)[1].split()[0] != "Z"


def end(pid_file: Path) -> None:
    if not pid_file.exists():
        return
    pid = int(pid_file.read_text("utf-8"))
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, check=False)
    elif alive(pid):
        os.kill(pid, 9)


@pytest.fixture
def stand_in(tmp_path: Path) -> Any:
    program, pid_file = tmp_path / "stand_in.py", tmp_path / "child.pid"
    program.write_text(STAND_IN, "utf-8")

    def argv(stays_s: float) -> list[str]:
        return [sys.executable, str(program), str(pid_file), str(stays_s)]

    yield argv, pid_file
    end(pid_file)


def test_the_limit_holds_although_a_child_keeps_the_output(stand_in: Any) -> None:
    argv, pid_file = stand_in
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        childproc.run_limited(argv(CHILD_S), timeout_s=3)
    assert time.monotonic() - started < WELL_BEFORE_S
    child = int(pid_file.read_text("utf-8"))
    deadline = time.monotonic() + 5
    while alive(child) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not alive(child)  # nothing is left running after the limit


def test_a_child_left_behind_is_neither_waited_for_nor_killed(stand_in: Any) -> None:
    argv, pid_file = stand_in
    started = time.monotonic()
    code, out = childproc.run_limited(argv(0), timeout_s=15)
    assert time.monotonic() - started < WELL_BEFORE_S
    assert (code, out.strip()) == (0, b"1.2.3 (stand-in)")
    assert alive(int(pid_file.read_text("utf-8")))


def test_the_program_gets_no_input_and_its_errors_are_not_its_answer() -> None:
    inner = "import sys; print(repr(sys.stdin.read())); print('no', file=sys.stderr); sys.exit(3)"
    outer = (
        "import sys; from boundkeep import childproc; "
        f"print(childproc.run_limited([sys.executable, '-c', {inner!r}], timeout_s=30))"
    )
    # a process whose own standard input has something to read: a terminal would too
    done = subprocess.run(
        [sys.executable, "-c", outer], input=b"typed", capture_output=True, check=True, timeout=60
    )
    code, out = ast.literal_eval(done.stdout.decode("ascii"))
    assert (code, out.strip()) == (3, b"''")
    assert done.stderr == b""


def test_only_the_start_of_a_long_output_is_read() -> None:
    program = f"import sys; sys.stdout.write('x' * {childproc.MAX_OUTPUT_BYTES * 3})"
    code, out = childproc.run_limited([sys.executable, "-c", program], timeout_s=30)
    assert (code, out) == (0, b"x" * childproc.MAX_OUTPUT_BYTES)


def test_the_folder_and_the_environment_are_the_callers(tmp_path: Path) -> None:
    program = "import os; print(os.getcwd()); print(os.environ.get('BK_CHILDPROC'))"
    env = {**os.environ, "BK_CHILDPROC": "given"}
    code, out = childproc.run_limited(
        [sys.executable, "-c", program], timeout_s=30, cwd=str(tmp_path), env=env
    )
    where, given = out.decode("utf-8", "replace").split()
    assert (code, given) == (0, "given")
    assert os.path.samefile(where, tmp_path)


def test_a_program_that_cannot_be_started_is_an_oserror(tmp_path: Path) -> None:
    with pytest.raises(OSError, match=r".*"):
        childproc.run_limited([str(tmp_path / "no-such-program")], timeout_s=5)


def test_ctrl_c_leaves_nothing_running(stand_in: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    argv, pid_file = stand_in
    real = subprocess.Popen.wait
    calls: list[float | None] = []

    def interrupted(self: Any, timeout: float | None = None) -> int:
        calls.append(timeout)
        if len(calls) > 1:
            return real(self, timeout)
        while not pid_file.exists() or not pid_file.read_text("utf-8"):
            time.sleep(0.05)
        raise KeyboardInterrupt

    monkeypatch.setattr(subprocess.Popen, "wait", interrupted)
    with pytest.raises(KeyboardInterrupt):
        childproc.run_limited(argv(CHILD_S), timeout_s=60)
    monkeypatch.undo()
    child = int(pid_file.read_text("utf-8"))
    deadline = time.monotonic() + 5
    while alive(child) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not alive(child)


# ------------------------------------------------------------------------------- who uses it


def wrapper(folder: Path, name: str, argv: list[str]) -> str:
    """``name`` as the shims are: a file that starts the real program and waits for it."""
    if sys.platform == "win32":
        made = folder / f"{name}.cmd"
        made.write_text("@" + subprocess.list2cmdline(argv) + "\r\n", encoding="mbcs")
    else:
        made = folder / name
        made.write_text("#!/bin/sh\n" + " ".join(f"'{a}'" for a in argv) + "\n", encoding="utf-8")
        made.chmod(0o755)
    return str(made)


def test_doctor_gives_up_on_a_claude_whose_child_does_not_end(
    stand_in: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    argv, _pid_file = stand_in
    monkeypatch.setattr(doctor, "_PROGRAM_TIMEOUT_S", 3.0)
    shim = wrapper(tmp_path, "claude", argv(CHILD_S))
    monkeypatch.setattr(doctor, "_on_path", lambda name: shim)
    monkeypatch.setattr("boundkeep.doctor.glob.glob", lambda pattern: [])
    started = time.monotonic()
    checks = doctor.check_claude_code()
    assert time.monotonic() - started < WELL_BEFORE_S
    assert [(c.status, "does not run" in c.detail) for c in checks] == [(doctor.WARN, True)]


def test_doctor_gives_up_on_a_git_whose_child_does_not_end(
    stand_in: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    argv, _pid_file = stand_in
    monkeypatch.setattr(doctor, "_PROGRAM_TIMEOUT_S", 3.0)
    shim = wrapper(tmp_path, "git", argv(CHILD_S))
    monkeypatch.setattr(doctor, "_on_path", lambda name: shim)
    started = time.monotonic()
    assert doctor._ask_git(["--version"]) is None
    assert time.monotonic() - started < WELL_BEFORE_S


def test_the_probe_of_the_interpreter_keeps_its_limit(
    stand_in: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    argv, _pid_file = stand_in
    monkeypatch.setattr(hookcmd, "_PROBE_TIMEOUT_S", 3.0)
    monkeypatch.setattr(hookcmd, "executable_problems", lambda path: [])
    shim = wrapper(tmp_path, "python", argv(CHILD_S))
    started = time.monotonic()
    assert hookcmd.interpreter_problems(shim) == ["it cannot be started (TimeoutExpired)"]
    assert time.monotonic() - started < WELL_BEFORE_S
