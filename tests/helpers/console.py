"""``boundkeep web --control`` in one process for the tests (M6): a real daemon object without a
transport, the real web application, and a list instead of the terminal."""

from __future__ import annotations

import asyncio
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from boundkeep import paths, protocol
from boundkeep.daemon.server import Daemon
from boundkeep.ipc.endpoint import new_endpoint, write_endpoint
from boundkeep.logstore import AuditLog
from boundkeep.policy import write_default_policy
from boundkeep.web import link as web_link
from boundkeep.web.app import create_app
from boundkeep.web.control import Control
from boundkeep.web.editor import PolicyEditor
from boundkeep.web.link import DaemonLink
from boundkeep.web.logindex import LogIndex
from boundkeep.web.security import Gate, Guard

# Arguments nested this deep cannot be read by Python's JSON on any platform: CPython 3.12 and 3.13
# stop at about 3000 levels on Windows and 10000 on Linux, 3.11 at about 1000.
TOO_DEEP = 100_000


class Rig:
    """The daemon, the console and what the user, the page and the hooks do to them."""

    def __init__(
        self, home: Path, monkeypatch: pytest.MonkeyPatch, *, port: int = 50123, policy: str = ""
    ) -> None:
        self.home = home
        self.port = port
        home.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(paths.HOME_ENV, str(home))
        self.policy = Path(paths.policy_file(str(home)))
        if policy:
            self.policy.write_text(policy, encoding="utf-8", newline="\n")
        else:
            write_default_policy(str(self.policy))
        self.log = AuditLog(paths.audit_log_file(str(home)))
        self.log.append({"ts": "2026-12-12T00:00:00+00:00", "event": "daemon", "action": "start"})
        self.daemon = Daemon(
            new_endpoint(str(home)), home=str(home), log=self.log, report=lambda _text: None
        )
        self.daemon._open_console_channel()
        write_endpoint(paths.endpoint_file(str(home)), self.daemon._endpoint)
        self.reachable = True
        monkeypatch.setattr(web_link.ipc_client, "call", self._call)
        self.terminal: list[str] = []
        self.control = Control(DaemonLink(), self.terminal.append)
        self.editor = PolicyEditor(str(self.policy), self.terminal.append, log_limit=0)
        self.gate = Gate()

    def _call(self, endpoint: Any, line: bytes, *, timeout_s: float) -> bytes:
        if not self.reachable:
            raise web_link.ipc_client.DaemonUnavailable("nobody is listening")
        return self._handle(line)

    def _handle(self, line: bytes) -> bytes:
        """One request, on a thread of its own: Playwright runs a loop in the test's thread."""
        box: list[bytes] = []

        def run() -> None:
            box.append(asyncio.run(self.daemon.handle(line.rstrip(b"\n"))))

        thread = threading.Thread(target=run)
        thread.start()
        thread.join()
        return box[0].rstrip(b"\n")

    def start(self) -> dict[str, Any]:
        return self.control.link.open(self.port)

    def app(self, **kw: Any) -> Guard:
        return create_app(
            LogIndex(paths.audit_log_file(str(self.home))),
            port=self.port,
            gate=self.gate,
            control=self.control,
            editor=self.editor,
            **kw,
        )

    # -- the user at the terminal ------------------------------------------------------------

    def type(self, line: str) -> None:
        self.control.confirmations.typed(line)

    def unlock(self) -> str:
        """Ask for the code, type it; returns the write token."""
        made, _seconds = self.control.ask_unlock()
        self.type(made.code)
        status = self.control.confirmations.status(made.ident)
        assert status is not None
        assert status["state"] == "done", status
        token: str = status["result"]["write_token"]
        return token

    # -- the hooks ---------------------------------------------------------------------------

    def send(self, event: str, payload: dict[str, Any]) -> protocol.Response:
        line = protocol.encode_request(event, payload, "t1").rstrip(b"\n")
        return protocol.decode_response(self._handle(line), "t1")

    @staticmethod
    def call(tool: str, tool_input: dict[str, Any], **more: Any) -> dict[str, Any]:
        return {
            "hook_event_name": "PreToolUse",
            "session_id": "sess-1",
            "prompt_id": "p1",
            "cwd": "E:\\proj",
            "project_dir": "E:\\proj",
            "tool_name": tool,
            "tool_use_id": f"toolu_{secrets.token_hex(4)}",
            "tool_input": tool_input,
            **more,
        }

    def ask(self, tool_input: dict[str, Any], tool: str = "Bash", **more: Any) -> HookProcess:
        payload = self.call(tool, tool_input, **more)
        assert self.send("pre", payload).decision == "ask"
        return HookProcess(self, payload)

    def records(self, event: str) -> list[dict[str, Any]]:
        return [r for r in self.log.tail(1000) if r.get("event") == event]


class HookProcess:
    """The PermissionRequest hook of one call; ``poll`` is one turn of its loop."""

    def __init__(self, rig: Rig, payload: dict[str, Any]) -> None:
        self.rig, self.payload = rig, payload
        self.ident = secrets.token_hex(16)
        event = {k: v for k, v in payload.items() if k != "tool_use_id"}
        event["hook_event_name"] = "PermissionRequest"
        self.first = rig.send("approval", {"approval_id": self.ident, "event": event}).decision

    def poll(self) -> str:
        return self.rig.send("approval", {"approval_id": self.ident}).decision

    def wait(self, seconds: float = 20.0) -> str:
        """Poll like the hook does until there is an answer."""
        end = time.monotonic() + seconds
        while (answer := self.poll()) == "ask":
            assert time.monotonic() < end, "no answer"
            time.sleep(0.1)
        return answer


def as_json(response: Any) -> dict[str, Any]:
    data = json.loads(response.content)
    assert isinstance(data, dict)
    return data
