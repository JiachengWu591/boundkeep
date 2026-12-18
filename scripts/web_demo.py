"""The pages of boundkeep with made-up data: to look at by hand, and for the screenshots in the docs.

    uv run python scripts/web_demo.py                     # prints a link, serves until Ctrl+C
    uv run python scripts/web_demo.py --shots DIR         # writes screenshots into DIR and ends
    uv run python scripts/web_demo.py --state off         # another state of the home page

Everything is in a throwaway folder: the log is ``web_demo_log.py``'s, the questions come from a
daemon object in this process that no hook can reach, and what the home page says about the
protection is made up here. Your own boundkeep is not looked at. The codes that the page shows are
typed by this script (``--serve`` prints them too), so this is no way to run the console for real.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import secrets
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import web_demo_log

from boundkeep import __version__, paths, protocol
from boundkeep.daemon.server import Daemon
from boundkeep.ipc.endpoint import new_endpoint
from boundkeep.logstore import AuditLog
from boundkeep.policy import write_default_policy
from boundkeep.web import command
from boundkeep.web.app import create_app
from boundkeep.web.control import Control
from boundkeep.web.editor import PolicyEditor
from boundkeep.web.link import DaemonLink
from boundkeep.web.logindex import LogIndex
from boundkeep.web.security import Gate

PROJECT = "E:\\demo\\shop"
USER = {"scope": "user", "path": "C:\\Users\\demo\\.claude\\settings.json", "folder": None}
OTHER = {
    "scope": "project", "path": "E:\\demo\\blog\\.claude\\settings.json", "folder": "E:\\demo\\blog",
}  # fmt: skip
INIT = "boundkeep init --scope user --web-approval"


def _home(state: str, reasons: list[dict[str, Any]], notes: list[dict[str, Any]]) -> dict[str, Any]:
    mode = "audit-only" if state == "audit-only" else None if state == "asks" else "enforce"
    return {
        "state": state,
        "reasons": reasons,
        "installs": [{**USER, "state": state, "reasons": reasons}],
        "stale": [],
        "notes": notes,
        "mode": mode,
        "version": __version__,
    }


MARKS = {"code": "marks", "count": 1, "command": "boundkeep taint list"}
HOMES: dict[str, dict[str, Any]] = {
    "on": _home("on", [], [MARKS]),
    "audit-only": _home(
        "audit-only", [], [{"code": "enforce", "command": "boundkeep mode enforce"}]
    ),
    "asks": _home("asks", [{"code": "daemon-unreachable", "command": "boundkeep app"}], []),
    "unsure": _home("unsure", [{"code": "hook-files-changed", "command": INIT}], []),
    "off": _home("off", [{"code": "hooks-missing", "command": INIT}], []),
}
HOMES["off"]["installs"].append(
    {**OTHER, "state": "unsure", "reasons": [{"code": "settings-unreadable", "command": None}]}
)
HOMES["off"]["stale"] = [
    {
        **OTHER,
        "folder": "E:\\demo\\old",
        "command": "boundkeep uninstall --project-dir E:\\demo\\old",
    }
]
QUESTIONS = [
    ("shop-4f1c", PROJECT, "npm publish --access public", "Publish the package"),
    ("shop-4f1c", PROJECT, "git push --tags origin main", "Push the release tag"),
    ("blog-92ab", "E:\\demo\\blog", "python tools/resize.py images", "Resize the pictures"),
]


class InProcessLink(DaemonLink):
    """The console's questions go straight to the daemon object of this process."""

    def __init__(self, daemon: Daemon) -> None:
        super().__init__()
        self.daemon = daemon

    def call(self, op: str, **fields: Any) -> dict[str, Any]:
        return self.daemon._console_op({"op": op, "console": self.ident, **fields})


class ShownEditor(PolicyEditor):
    """The path of the throwaway policy holds the name of whoever runs this: not for a picture."""

    def current(self) -> dict[str, Any]:
        return {**super().current(), "path": "C:\\Users\\demo\\.boundkeep\\policy.yaml"}


class Demo:
    def __init__(self, root: Path, state: str, lang: str, *, quiet: bool) -> None:
        home = root / "home"
        home.mkdir()
        self.state = state
        self.stop = threading.Event()
        write_default_policy(paths.policy_file(str(home)))
        log_path = root / "audit.jsonl"
        log = AuditLog(str(log_path))
        now = datetime.datetime.now(datetime.UTC)
        for record in web_demo_log.records():
            log.append(record)
        for minutes, tool, text in ((4, "Bash", "git status"), (2, "PowerShell", "Get-ChildItem")):
            stamp = (now - datetime.timedelta(minutes=minutes)).isoformat(timespec="milliseconds")
            record = web_demo_log._rec(0, "shop-4f1c", tool_name=tool, command=text)
            log.append({**record, "ts": stamp})
        self.daemon = Daemon(
            new_endpoint(str(home)),
            home=str(home),
            log=AuditLog(str(root / "daemon.jsonl")),
            report=lambda _text: None,
        )
        self.said: list[str] = []
        self.control = Control(InProcessLink(self.daemon), self._out)
        self.quiet = quiet
        self.sock = command._socket("127.0.0.1", 0)
        self.port = int(self.sock.getsockname()[1])
        self.control.link.open(self.port)
        self.gate = Gate()
        self.app = create_app(
            LogIndex(str(log_path)),
            port=self.port,
            gate=self.gate,
            control=self.control,
            editor=ShownEditor(paths.policy_file(str(home)), self._out, log_limit=0),
            home=lambda: HOMES[self.state],
            lang=lang,
        )
        self.link = f"http://127.0.0.1:{self.port}/login?token={self.gate.token}"
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        threading.Thread(target=self._upkeep, daemon=True).start()

    def _out(self, text: str) -> None:
        self.said.append(text)
        if not self.quiet:
            print(f"[terminal] {text}", flush=True)

    def _serve(self) -> None:
        command.run_server(self.app, self.sock, self.stop, closing=self.control.closing)

    def _upkeep(self) -> None:
        while not self.stop.wait(0.5):
            self.daemon._web.tick()
            self.control.beat()

    def send(self, event: str, payload: dict[str, Any]) -> protocol.Response:
        line = protocol.encode_request(event, payload, "demo").rstrip(b"\n")
        box: list[bytes] = []
        # a thread of its own: Playwright runs an event loop in the main one
        one = threading.Thread(target=lambda: box.append(asyncio.run(self.daemon.handle(line))))
        one.start()
        one.join()
        return protocol.decode_response(box[0].rstrip(b"\n"), "demo")

    def type_code(self) -> None:
        """What a person does in the terminal."""
        active = self.control.confirmations._active
        if active is not None:
            self.control.confirmations.typed(active.code)

    def ask(self, session: str, folder: str, text: str, about: str) -> None:
        """A call that boundkeep asks about, and the hook that waits for the answer."""
        payload = {
            "hook_event_name": "PreToolUse", "session_id": session, "prompt_id": "p",
            "cwd": folder, "project_dir": folder, "tool_name": "Bash",
            "tool_use_id": f"toolu_{secrets.token_hex(4)}",
            "tool_input": {"command": text, "description": about},
        }  # fmt: skip
        self.send(protocol.EVENT_PRE, payload)
        event = {k: v for k, v in payload.items() if k != "tool_use_id"}
        event["hook_event_name"] = "PermissionRequest"
        ident = secrets.token_hex(16)

        def wait() -> None:
            answer = self.send("approval", {"approval_id": ident, "event": event}).decision
            while answer == "ask" and not self.stop.wait(0.5):
                answer = self.send("approval", {"approval_id": ident}).decision

        threading.Thread(target=wait, daemon=True).start()

    def end(self) -> None:
        self.stop.set()
        self.daemon._session.close()


def shots(target: Path, root: Path) -> int:
    """The same pages in both languages, both themes and a narrow window."""
    from playwright.sync_api import sync_playwright

    target.mkdir(parents=True, exist_ok=True)
    wide, narrow = {"width": 1180, "height": 860}, {"width": 430, "height": 860}
    demo = Demo(root, "on", "zh", quiet=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_context(
            viewport=wide, color_scheme="light", device_scale_factor=1.5
        ).new_page()
        problems: list[str] = []
        page.on("pageerror", lambda error: problems.append(str(error)))
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
        page.goto(demo.link)

        def shot(name: str) -> None:
            page.wait_for_timeout(350)
            page.screenshot(path=str(target / f"{name}.png"))

        page.wait_for_selector("#hero.state-on")
        page.wait_for_selector("#today .number")
        shot("home-zh-light")
        page.locator("#unlock:enabled").click()
        page.wait_for_selector("#code-box:not([hidden])")
        shot("code-zh-light")
        demo.type_code()
        page.wait_for_selector("#lock:enabled")
        for question in QUESTIONS:
            demo.ask(*question)
        page.wait_for_selector("#badge:not([hidden])")
        page.wait_for_function("document.querySelectorAll('.card').length === 3")
        shot("home-waiting-zh-light")
        page.locator("#tab-questions").click()
        page.wait_for_selector(".approve:enabled")
        shot("questions-zh-light")
        page.locator("#tab-policy").click()
        page.wait_for_selector("#rules tr")
        shot("rules-zh-light")
        page.locator("#tab-log").click()
        page.wait_for_selector("#stream-rows tr")
        shot("log-zh-light")
        page.locator("#tab-home").click()
        page.locator("#theme").click()
        for state in ("audit-only", "asks", "unsure", "off", "on"):
            demo.state = state
            page.locator("#tab-log").click()
            page.locator("#tab-home").click()
            page.wait_for_selector(f"#hero.state-{state}")
            shot(f"home-{state}-zh-dark")
        page.locator("#lang").click()
        shot("home-en-dark")
        page.locator("#tab-questions").click()
        shot("questions-en-dark")
        page.locator("#theme").click()
        page.wait_for_selector(".approve:enabled")  # usable one second after they are shown
        shot("questions-en-light")
        page.locator("#tab-home").click()
        shot("home-en-light")
        page.set_viewport_size(narrow)
        shot("home-en-narrow")
        page.locator("#lang").click()
        page.locator("#tab-questions").click()
        shot("questions-zh-narrow")
        browser.close()
    demo.end()
    print(f"wrote {len(list(target.glob('*.png')))} pictures to {target}")
    for problem in problems:
        print(f"page error: {problem}")
    return 1 if problems else 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--shots", metavar="DIR", help="write screenshots into DIR and end")
    ap.add_argument("--state", choices=tuple(HOMES), default="on", help="of the home page")
    ap.add_argument("--lang", choices=("zh", "en"), default="zh")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="bk_web_demo_", ignore_cleanup_errors=True) as folder:
        if args.shots:
            return shots(Path(args.shots), Path(folder))
        demo = Demo(Path(folder), args.state, args.lang, quiet=False)
        print(f"open this link once: {demo.link}", flush=True)
        try:
            while True:
                time.sleep(1.0)
                if demo.control.confirmations._active is not None:
                    time.sleep(4.0)  # long enough to see the code on the page
                    demo.type_code()
                if demo.daemon._web.accepting and not demo.daemon._web._items:
                    for question in QUESTIONS:
                        demo.ask(*question)
        except KeyboardInterrupt:
            demo.end()
    return 0


if __name__ == "__main__":
    sys.exit(main())
