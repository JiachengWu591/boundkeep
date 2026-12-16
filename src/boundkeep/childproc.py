"""Running another program for a short answer, for no longer than it was given.

``subprocess.run(capture_output=True, timeout=...)`` does not keep its limit when the program has
children: at the limit it kills the program it started and then, on Windows, reads the pipes until
everybody who holds them is gone. ``claude`` is often such a program (a version manager's shim, an
npm ``claude.cmd`` that starts node), and ``boundkeep doctor`` hung for as long as the child did
(0.1.0 and 0.2.0; with a limit of 20 s it came back after 46 s, when the stand-in's child ended).
Used by ``doctor`` and by ``hookcmd``'s probe of the interpreter; the hook's own self-check in
``install`` needs both streams and stdin, and has had its own way of keeping the limit.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from typing import Any, Final

MAX_OUTPUT_BYTES: Final = 64 * 1024  # of what the program wrote, this much is read
_REAP_S: Final = 3.0  # how long to wait for a killed program


def kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Kill the program and the processes it started, best effort, without touching its pipes.

    Windows: the tree is found by parent ids, so this must come before ``proc`` itself is killed.
    POSIX: the program must have a session of its own (``start_new_session``)."""
    if os.name == "nt":
        taskkill = os.path.join(
            os.environ.get("SYSTEMROOT", "C:\\Windows"), "System32", "taskkill.exe"
        )
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(  # noqa: S603  # fixed system tool, no shell, our own pid
                [taskkill, "/T", "/F", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
                shell=False,
            )
    else:  # pragma: no cover  # POSIX is a design goal, not yet exercised (spec 5.1)
        killpg = getattr(os, "killpg", None)
        if killpg is not None:
            with contextlib.suppress(OSError):
                killpg(proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
    with contextlib.suppress(OSError):
        proc.kill()


def run_limited(
    argv: Sequence[str] | str,
    *,
    timeout_s: float,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[int, bytes]:
    """(exit code, the first ``MAX_OUTPUT_BYTES`` of stdout) of a program that gets no input.

    Raises ``OSError`` when it cannot be started and ``subprocess.TimeoutExpired`` when it has not
    ended after ``timeout_s``; the program and what it started are killed then. The output goes to
    a file, not a pipe, so nobody who keeps it open can be waited for: neither after the limit nor
    after a program that ended and left a child running (which is left alone)."""
    session: dict[str, Any] = {} if os.name == "nt" else {"start_new_session": True}
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(  # noqa: S603  # the callers' fixed arguments, no shell
            argv if isinstance(argv, str) else list(argv),
            stdin=subprocess.DEVNULL,  # a question would never be seen, let alone answered
            stdout=out,
            stderr=subprocess.DEVNULL,
            cwd=cwd,
            env=None if env is None else dict(env),
            shell=False,
            **session,
        )
        try:
            code = proc.wait(timeout=timeout_s)
        except BaseException:  # the limit, or Ctrl+C
            kill_tree(proc)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=_REAP_S)
            raise
        out.seek(0)
        return code, out.read(MAX_OUTPUT_BYTES)
