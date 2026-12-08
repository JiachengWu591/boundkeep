"""``boundkeep web`` end to end (M5, spec §11): the real daemon judges hook events, the real
``boundkeep web`` started from the CLI shows them, with the login link it prints.

Runs against a throwaway user profile (see ``test_cli_flow.Machine``)."""

from __future__ import annotations

import contextlib
import http.cookiejar
import json
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from typing import Any

import pytest

pytest.importorskip("starlette")
pytest.importorskip("uvicorn")

from tests.e2e.test_cli_flow import (  # noqa: F401 - fixtures
    Machine,
    RunningDaemon,
    daemon,
    machine,
)

pytestmark = pytest.mark.e2e

LINK = re.compile(r"(http://127\.0\.0\.1:(\d+)/login\?token=[A-Za-z0-9_-]+)")


class Web:
    def __init__(self, machine: Machine, *args: str) -> None:
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)  # Windows only
        self.process = subprocess.Popen(
            [sys.executable, "-m", "boundkeep", "web", *args],
            env=machine.env,
            cwd=str(machine.project),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=flags,
        )
        self.lines: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.output: list[str] = []
        self.link = ""
        self.port = 0
        deadline = time.monotonic() + 30
        while not self.link:
            try:
                line = self.lines.get(timeout=max(0.1, deadline - time.monotonic()))
            except queue.Empty:
                self.stop()
                raise AssertionError("no login link:\n" + "".join(self.output)) from None
            self.output.append(line)
            found = LINK.search(line)
            if found:
                self.link, self.port = found.group(1), int(found.group(2))
        jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def _read(self) -> None:
        assert self.process.stdout is not None
        for raw in self.process.stdout:
            self.lines.put(raw.decode("utf-8", "replace"))

    def get(self, path: str) -> Any:
        url = f"http://127.0.0.1:{self.port}{path}"
        with self.opener.open(url, timeout=10) as answer:
            return json.loads(answer.read().decode("utf-8"))

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
        with contextlib.suppress(Exception):
            self.process.wait(timeout=10)


@pytest.fixture
def web(machine: Machine, daemon: RunningDaemon) -> Iterator[Web]:
    running = Web(machine)
    try:
        yield running
    finally:
        running.stop()


def _wait(check: Any, timeout: float = 15.0) -> Any:
    deadline = time.monotonic() + timeout
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() > deadline:
            raise AssertionError("timed out")
        time.sleep(0.2)


def test_the_viewer_shows_what_the_daemon_logs(machine: Machine, web: Web) -> None:
    with pytest.raises(urllib.error.HTTPError) as refused:  # no session yet
        web.get("/api/events")
    assert refused.value.code == 401
    with web.opener.open(web.link, timeout=10) as answer:  # the printed link, once
        assert answer.status == 200  # followed the 303 to the page
    before = web.get("/api/events")["matching"]
    # both are allowed by the default policy: the hook answers "no decision" (empty output)
    for payload in (
        machine.read_event("seen-by-web.txt"),
        machine.pre_event("Get-Item BOUNDKEEP_WEB_MARK"),
    ):
        assert machine.hook("PreToolUse", payload).returncode == 0

    def arrived() -> Any:
        rows = web.get("/api/events")["rows"]
        summaries = " | ".join(r["summary"] for r in rows)
        return rows if "BOUNDKEEP_WEB_MARK" in summaries and "seen-by-web" in summaries else None

    rows = _wait(arrived)
    assert web.get("/api/events")["matching"] >= before + 2
    read = next(r for r in rows if "seen-by-web" in r["summary"])
    assert read["tool"] == "Read"
    assert read["summary"].startswith("file_path=")  # the audit record's target (revision 65)
    detail = web.get(f"/api/events/{read['seq']}")
    assert detail["record"]["target"]["file_path"].endswith("seen-by-web.txt")
    assert web.get("/api/stats")["calls"] >= 2
    with pytest.raises(urllib.error.HTTPError) as spent:  # the link works once
        web.opener.open(web.link, timeout=10)
    assert spent.value.code == 401


def test_unsafe_bind_needs_an_address_and_warns(machine: Machine) -> None:
    refused = machine.cli("web", "--unsafe-bind", "not-an-address", timeout=60)
    assert refused.returncode == 2
    assert "IP address" in refused.stderr
    running = Web(machine, "--unsafe-bind", "127.0.0.1")
    try:
        assert any("WARNING" in line for line in running.output) or _wait(
            lambda: any("WARNING" in line for line in running.output + _drain(running))
        )
    finally:
        running.stop()


def _drain(web: Web) -> list[str]:
    out: list[str] = []
    with contextlib.suppress(queue.Empty):
        while True:
            out.append(web.lines.get_nowait())
    web.output.extend(out)
    return out
