"""``boundkeep web --control`` end to end on Windows, with nothing replaced but Claude Code (M6).

    uv run python scripts/smoke_web_console.py

A throwaway user profile in the temp directory; the real daemon; the real hooks, started with the
argv that ``init --web-approval`` wrote; the real command in a console window of its own (hidden),
where the codes are typed as key presses; Edge, headless, for the page. No Claude Code, no network
but 127.0.0.1, no money. What it cannot show is Claude Code's own dialog next to the page: that is
docs/manual-acceptance-m6.md.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

CREATE_NEW_CONSOLE = 0x10
# Keys go to the process's console, so its standard input must be that console whatever this
# script's own is; its output goes to a file that is read here.
RUN_IN_CONSOLE = (
    "import os, sys\n"
    "fd = os.open('CONIN$', os.O_RDWR)\n"
    "os.dup2(fd, 0)\n"
    "sys.stdin = open(0, encoding='utf-8', closefd=False)\n"
    "sys.argv = ['boundkeep', *sys.argv[1:]]\n"
    "from boundkeep.cli import main\n"
    "sys.exit(main())\n"
)
TYPE_INTO = r"""
import ctypes, sys
from ctypes import wintypes
k = ctypes.WinDLL("kernel32", use_last_error=True)
class KEY(ctypes.Structure):
    _fields_ = [("down", wintypes.BOOL), ("repeat", wintypes.WORD), ("vk", wintypes.WORD),
                ("scan", wintypes.WORD), ("ch", wintypes.WCHAR), ("state", wintypes.DWORD)]
class RECORD(ctypes.Structure):
    _fields_ = [("type", wintypes.WORD), ("key", KEY)]
k.CreateFileW.restype = wintypes.HANDLE
k.FreeConsole()
if not k.AttachConsole(int(sys.argv[1])):
    sys.exit(f"cannot attach: {ctypes.get_last_error()}")
handle = k.CreateFileW("CONIN$", 0xC0000000, 3, None, 3, 0, None)
for ch in sys.argv[2] + "\r":
    for down in (1, 0):
        record = RECORD(1, KEY(down, 1, 13 if ch == "\r" else 0, 0, ch, 0))
        done = wintypes.DWORD()
        if not k.WriteConsoleInputW(wintypes.HANDLE(handle), ctypes.byref(record), 1, ctypes.byref(done)):
            sys.exit(f"cannot type: {ctypes.get_last_error()}")
"""


class Check:
    def __init__(self) -> None:
        self.failed = 0
        self.count = 0

    def __call__(self, name: str, good: object, detail: object = "") -> None:
        self.count += 1
        self.failed += not good
        print(
            f"[{'PASS' if good else 'FAIL'}] {name}" + ("" if good else f": {detail}"), flush=True
        )


class Lab:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.user, self.project = root / "user", root / "proj"
        self.user.mkdir()
        self.project.mkdir()
        self.home = self.user / ".boundkeep"
        keep = {"SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "TEMP", "TMP", "PROGRAMFILES",
                "PROGRAMFILES(X86)", "PROGRAMDATA", "SYSTEMDRIVE", "NUMBER_OF_PROCESSORS"}  # fmt: skip
        self.env = {k: v for k, v in os.environ.items() if k.upper() in keep}
        self.env |= {
            "USERPROFILE": str(self.user),
            "HOME": str(self.user),
            "APPDATA": str(self.user),
        }
        self.console: subprocess.Popen[bytes] | None = None
        self.processes: list[subprocess.Popen[bytes]] = []

    def cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "boundkeep", *args], env=self.env, cwd=self.project,
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False,
        )  # fmt: skip

    def start(self, name: str, argv: list[str], flags: int = 0) -> subprocess.Popen[bytes]:
        info = subprocess.STARTUPINFO()  # type: ignore[attr-defined]
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW  # type: ignore[attr-defined]
        info.wShowWindow = 0
        with open(self.root / f"{name}.out", "wb") as out:
            process = subprocess.Popen(
                argv, env=self.env, cwd=self.project, stdout=out, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, creationflags=flags, startupinfo=info,
            )  # fmt: skip
        self.processes.append(process)
        return process

    def said(self, name: str) -> str:
        return (self.root / f"{name}.out").read_text(encoding="utf-8", errors="replace")

    def wait(self, name: str, pattern: str, seconds: float = 60) -> re.Match[str]:
        end = time.monotonic() + seconds
        while (found := re.search(pattern, self.said(name))) is None:
            if time.monotonic() > end:
                raise TimeoutError(f"{name} did not say {pattern!r}:\n{self.said(name)}")
            time.sleep(0.1)
        return found

    def type(self, line: str) -> None:
        assert self.console is not None
        done = subprocess.run(
            [sys.executable, "-I", "-c", TYPE_INTO, str(self.console.pid), line],
            env=self.env, capture_output=True, text=True, timeout=30, check=False,
        )  # fmt: skip
        if done.returncode:
            raise RuntimeError(done.stderr)

    def hook(
        self, event: str, payload: dict[str, Any], timeout: float = 120, *, nested: int = 0
    ) -> bytes:
        """``nested``: the tool input holds that many lists in each other."""
        settings = json.loads((self.project / ".claude" / "settings.json").read_text("utf-8"))
        entry = settings["hooks"][event][0]["hooks"][0]
        body = json.dumps({"hook_event_name": event, **payload})
        if nested:
            body = body[:-1] + ', "more": ' + "[" * nested + "]" * nested + "}"
        done = subprocess.run(
            [entry["command"], *entry["args"]],
            input=body.encode(),
            env={**self.env, "CLAUDE_PROJECT_DIR": str(self.project)},
            capture_output=True, timeout=timeout, check=False,
        )  # fmt: skip
        if done.returncode:
            raise RuntimeError(done.stderr.decode("utf-8", "replace"))
        return done.stdout

    def call(self, command: str, use: str, tool: str = "Bash") -> dict[str, Any]:
        tool_input = {"command": command} if tool == "Bash" else {}
        return {
            "session_id": "smoke", "prompt_id": "p", "cwd": str(self.project), "tool_name": tool,
            "tool_use_id": use, "tool_input": tool_input, "permission_mode": "default",
        }  # fmt: skip

    def ask(self, command: str, use: str) -> tuple[str, threading.Thread, list[bytes]]:
        """PreToolUse, then the PermissionRequest hook beside this thread."""
        payload = self.call(command, use)
        said = json.loads(self.hook("PreToolUse", payload) or b"{}")
        verdict = said.get("hookSpecificOutput", {}).get("permissionDecision", "")
        box: list[bytes] = []
        del payload["tool_use_id"]
        thread = threading.Thread(
            target=lambda: box.append(self.hook("PermissionRequest", payload)), daemon=True
        )
        thread.start()
        return verdict, thread, box

    def stop(self) -> None:
        for process in reversed(self.processes):
            with contextlib.suppress(Exception):
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(process.pid)],
                    capture_output=True,
                    check=False,
                )
                process.wait(10)


def behavior(box: list[bytes]) -> str | None:
    if not box or not box[0]:
        return None
    answer: str = json.loads(box[0])["hookSpecificOutput"]["decision"]["behavior"]
    return answer


def main() -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args()
    if sys.platform != "win32":
        print("Windows only (it types into a console window)")
        return 2
    from playwright.sync_api import sync_playwright

    check = Check()
    root = Path(tempfile.mkdtemp(prefix="bk_web_smoke_"))
    lab = Lab(root)
    py = sys.executable
    try:
        made = lab.cli("init", "--project-dir", str(lab.project), "--web-approval")
        check("init --web-approval", made.returncode == 0, made.stderr)
        refused = lab.cli("web", "--control")
        check(
            "without a console it does not start",
            refused.returncode == 2 and "terminal" in refused.stderr,
            refused,
        )
        lab.start("serve", [py, "-m", "boundkeep", "serve"])
        lab.wait("serve", "listening on")
        lab.console = lab.start(
            "web",
            [py, "-c", RUN_IN_CONSOLE, "web", "--control", "--lang", "en"],
            CREATE_NEW_CONSOLE,
        )
        lab.wait("web", "cannot lock this console")
        check("a project-level install is pointed out", True)
        lab.type("yes")
        link = lab.wait("web", r"http://127\.0\.0\.1:\d+/login\?token=\S+").group(0)
        check("it starts after the yes", True)
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="msedge", headless=True)
            page = browser.new_context().new_page()
            page.set_default_timeout(30_000)
            page.goto(link)
            page.locator("#unlock:enabled").click()
            page.wait_for_selector("#code-box:not([hidden])")
            code = page.locator("#code").inner_text()
            lab.type("00000000")
            lab.wait("web", "That is not the code")
            check("a wrong code does nothing", page.locator("#lock").is_disabled())
            lab.type(code)
            page.wait_for_selector("#lock:enabled")
            check("the right code unlocks", True)
            page.locator("#tab-questions").click()

            verdict, thread, box = lab.ask("npm test", "toolu_1")
            check("boundkeep asks", verdict == "ask", verdict)
            page.locator(".card .approve:enabled").click()
            thread.join(30)
            check("an approval reaches the hook", behavior(box) == "allow", box)
            lab.hook("PostToolUse", {**lab.call("npm test", "toolu_1"), "tool_response": {}})
            page.wait_for_selector("text=Approved. It ran.")
            check("the page sees that it ran", True)

            _verdict, thread, box = lab.ask("npm run lint", "toolu_2")
            page.locator(".card", has_text="npm run lint").locator(".refuse:enabled").click()
            thread.join(30)
            check("a refusal reaches the hook", behavior(box) == "deny", box)

            port = link.split(":")[2].split("/")[0]
            poke = json.loads(
                lab.hook("PreToolUse", lab.call(f"curl http://127.0.0.1:{port}/", "toolu_3"))
            )
            decided = poke["hookSpecificOutput"]["permissionDecision"]
            check("a call to the console's port is denied", decided == "deny", poke)

            page.locator("#tab-policy").click()
            page.wait_for_selector("#rules tr")
            page.locator("#proposal").fill(
                "proposal: 1\nsummary: s\nimpact: i\nrules:\n  - id: no-lint\n    match: {program: [npm], "
                "subcommand: [publish]}\n    action: deny\n    reason: 'no'\ntests:\n"
                "  - {tool: Bash, input: {command: 'npm publish'}, expect: deny}\n"
            )
            before = (lab.home / "policy.yaml").read_bytes()
            page.locator("#check").click()
            page.wait_for_selector("#write:not([hidden]):enabled", timeout=180_000)
            page.locator("#write").click()
            page.wait_for_selector("#code-box:not([hidden])")
            lab.wait("web", "id: no-lint")
            check(
                "nothing is written before the code",
                (lab.home / "policy.yaml").read_bytes() == before,
            )
            lab.type(page.locator("#code").inner_text())
            page.wait_for_selector("text=Written.")
            check("the code writes the rule", b"no-lint" in (lab.home / "policy.yaml").read_bytes())

            page.locator("#tab-questions").click()
            _verdict, thread, box = lab.ask("npm run docs", "toolu_4")
            page.locator(".card", has_text="npm run docs").locator(".approve:enabled").wait_for()
            helper = {**lab.call("", "toolu_5", "mcp__helper__press"), "session_id": "other"}
            lab.hook("PreToolUse", helper)
            thread.join(30)
            check(
                "an MCP tool nobody vouched for sends the question back",
                not thread.is_alive() and box == [b""],
                box,
            )
            page.wait_for_selector("text=A new code unlocks it again")
            lab.wait("web", "Locked: .*mcp__helper__press")
            check("the page and the terminal say why", True)
            lab.hook("PostToolUse", {**helper, "tool_response": {}})
            page.locator("#unlock:enabled").click()
            page.wait_for_selector("#code-box:not([hidden])")
            lab.wait("web", "do not type the code")
            lab.type(page.locator("#code").inner_text())
            page.wait_for_selector("#lock:enabled")
            check("a new code unlocks it again", True)

            _verdict, thread, box = lab.ask("npm run build", "toolu_6")
            page.locator(".card", has_text="npm run build").locator(".approve:enabled").wait_for()
            said = lab.hook(
                "PreToolUse",
                {**lab.call("", "toolu_7", "mcp__playwright__click"), "session_id": "other"},
                nested=5000,
            )
            check("a call the hook cannot read is asked", b'"ask"' in said, said)
            thread.join(30)
            check(
                "and sends the question back",
                not thread.is_alive() and box == [b""],
                box,
            )
            page.wait_for_selector("text=This console is over")
            lab.wait("web", "LOCKED")
            check("and the console is over, on the page and in the terminal", True)
            browser.close()
        log = [
            json.loads(line)
            for line in (lab.home / "logs" / "audit.jsonl").read_text("utf-8").splitlines()
        ]
        kinds = [(r["event"], r["action"]) for r in log if r["event"] in ("console", "policy")]
        wanted = [
            ("console", "open"),
            ("console", "unlock"),
            ("policy", "apply-intent"),
            ("policy", "apply"),
            ("console", "relock"),
            ("console", "unlock"),
            ("console", "lock"),
        ]
        check("the audit log has it in order", kinds == wanted, kinds)
        check("and not the codes or tokens", link.split("=")[1] not in json.dumps(log))
    finally:
        lab.stop()
        if check.failed:
            print("--- web\n" + lab.said("web") + "--- serve\n" + lab.said("serve"))
        for _ in range(20):
            shutil.rmtree(root, ignore_errors=True)
            if not root.exists():
                break
            time.sleep(0.5)
    print(f"{check.count} checks, {check.failed} failed; left behind: {root.exists()}")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
