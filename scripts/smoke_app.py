"""``boundkeep app`` end to end on Windows, with nothing replaced but Claude Code (M7).

    uv run python scripts/smoke_app.py

A throwaway user profile in the temp directory; the real command in a console window of its own
(hidden), where the answers and the codes are typed as key presses; the first setup; the daemon it
starts in the background; the real hooks; the page in the window it opens (Edge or Chrome, moved
off the screen and looked at through its debugging port). No Claude Code, no network but
127.0.0.1, no money, and no icon: the folders of the icon can be the real desktop's even in a
throwaway profile. What it cannot show is in docs/manual-acceptance-m7.md.

The page counts as closed after 6 seconds here instead of 30.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from smoke_web_console import CREATE_NEW_CONSOLE, RUN_IN_CONSOLE, Check, Lab, behavior

# Only how the window is shown and looked at, and how long a closed page is waited for.
CHANGES = (
    "from boundkeep import app\n"
    "argv = app.browser_argv\n"
    "app.browser_argv = lambda *a: [x for x in argv(*a) if 'window-size' not in x] + ["
    "'--window-position=-2400,-2400', '--remote-debugging-port=0']\n"
    "app.LOOK_S = 0.4\n"
    "app.Watch.__init__.__kwdefaults__['look_s'] = 0.4\n"
)
RUN = RUN_IN_CONSOLE.replace(
    "from boundkeep.cli import main\n", CHANGES + "from boundkeep.cli import main\n"
)


class AppLab(Lab):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.pids: list[int] = []
        self.looked_at: set[str] = set()

    def app(self, name: str, *more: str) -> subprocess.Popen[bytes]:
        argv = [sys.executable, "-E", "-P", "-c", RUN, "app", "--lang", "en", *more]
        self.console = self.start(name, argv, CREATE_NEW_CONSOLE)
        return self.console

    def ping(self) -> dict[str, str]:
        from boundkeep import background

        return background.ping(str(self.home)) or {}

    def daemon(self) -> int:
        from boundkeep import paths
        from boundkeep.daemon.lifecycle import read_pid

        pid = read_pid(paths.pid_file(str(self.home))) or 0
        self.pids.append(pid)
        return pid

    def debugging(self, seconds: float = 30) -> str:
        """The address of the debugging port of a window not looked at yet."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            found = [
                p for p in (self.home / "browser").glob("*/DevToolsActivePort")
                if ".old" not in p.parent.name
            ]  # fmt: skip
            with contextlib.suppress(OSError, IndexError, ValueError):
                (new,) = [p for p in found if p.parent.name not in self.looked_at]
                port = int(new.read_text("utf-8").split()[0])
                self.looked_at.add(new.parent.name)
                return f"http://127.0.0.1:{port}"
            time.sleep(0.1)
        raise TimeoutError("no browser window")

    def stop(self) -> None:
        super().stop()
        for pid in {p for p in self.pids if p}:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(pid)], capture_output=True)


def left_running(root: Path) -> list[str]:
    """Processes whose command line names the throwaway folder."""
    script = (
        "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*"
        + root.name
        + "*' -and $_.ProcessId -ne $PID } | ForEach-Object { $_.Name }"
    )
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", script], capture_output=True, text=True
    )
    return done.stdout.split()


def page_of(playwright: Any, lab: AppLab) -> tuple[Any, Any]:
    address = lab.debugging()
    for attempt in range(4):  # a browser that is still starting can leave the first try hanging
        time.sleep(1.5)
        try:
            browser = playwright.chromium.connect_over_cdp(address, timeout=6_000)
            break
        except Exception:
            if attempt == 3:
                raise
    end = time.monotonic() + 30
    while time.monotonic() < end:
        for context in browser.contexts:
            for page in context.pages:
                if page.url.startswith("http://127.0.0.1"):
                    page.set_default_timeout(30_000)
                    return browser, page
        time.sleep(0.1)
    raise TimeoutError("the window shows no page")


def main() -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args()
    if sys.platform != "win32":
        print("Windows only")
        return 2
    from playwright.sync_api import sync_playwright

    check = Check()
    root = Path(tempfile.mkdtemp(prefix="bk_app_smoke_"))
    lab = AppLab(root)
    names: list[str] = []
    try:
        piped = lab.cli("app", "--lang", "en")
        check(
            "without a console it does not start",
            piped.returncode == 1 and "interactive terminal" in piped.stderr,
            piped,
        )
        check("and writes nothing", not lab.home.exists() and not (lab.user / ".claude").exists())

        # ---- the first start: setup, daemon, page
        with sync_playwright() as p:
            first = lab.app("first")
            names.append("first")
            for question in (
                "What should boundkeep protect",
                "also be answered",
                "How should it start",
            ):
                lab.wait("first", question)
                lab.type("")
            lab.wait("first", "This will be written")
            check("nothing is written before the yes", not lab.home.exists())
            lab.type("yes")
            lab.wait("first", "The setup is done", 120)
            lab.wait("first", "started in the background \\(audit-only")
            lab.daemon()
            settings = json.loads((lab.user / ".claude" / "settings.json").read_text("utf-8"))
            check("the hooks are there", "PermissionRequest" in settings["hooks"])
            check("the daemon only writes down", lab.ping().get("mode") == "audit-only")
            shutil.copytree(lab.user / ".claude", lab.project / ".claude")  # where Lab.hook looks
            browser, page = page_of(p, lab)
            page.locator("#unlock:enabled").wait_for()
            check("the page is logged in, in a window of its own", page.url.endswith("/"), page.url)
            page.wait_for_selector("#hero.state-audit-only")
            check("and says that nothing is stopped yet", True)
            check("its link is not in the terminal", "token=" not in lab.said("first"))
            said = lab.hook("PreToolUse", lab.call("npm publish", "toolu_0"))
            check("audit-only asks nobody", said == b"", said)
            lab.cli("mode", "enforce")
            page.wait_for_selector("#hero.state-on", timeout=20_000)
            last = page.locator("#last-text").inner_text()
            check("now protected, and the call was seen", "Bash" in last, last)
            page.locator("#lang").click()
            shown = page.locator("#state-title").inner_text()
            check("also in Chinese", shown == "保护生效", shown)
            page.locator("#lang").click()

            page.locator("#unlock").click()
            page.wait_for_selector("#code-box:not([hidden])")
            lab.type(page.locator("#code").inner_text())
            page.wait_for_selector("#lock:enabled")
            verdict, thread, box = lab.ask("npm test", "toolu_1")
            check("boundkeep asks", verdict == "ask", verdict)
            page.locator("#waiting-go").click()
            page.locator(".card .approve:enabled").click()
            thread.join(30)
            check("an approval reaches the hook", behavior(box) == "allow", box)

            # ---- started once more while the page is in use
            second = lab.app("second")
            names.append("second")
            lab.wait("second", "boundkeep is running")
            lab.wait("second", "is open and in use")
            lab.type("no")
            check(
                "no keeps the page", second.wait(20) == 0 and "stays as it is" in lab.said("second")
            )
            check("and its lock", lab.ping().get("web_console") == "unlocked", lab.ping())
            third = lab.app("third")
            names.append("third")
            lab.wait("third", "is open and in use")
            lab.type("yes")
            lab.wait("third", "opens in a window of its own")
            code = first.wait(30)
            check(
                "yes takes its place, and the first one ends",
                code == 0 and "this one is over" in lab.said("first"),
                (code, lab.said("first")[-400:]),
            )
            page.wait_for_selector("text=another console was started")
            check("and its page says so", True)
            page.close()
            with contextlib.suppress(Exception):
                browser.close()

            # ---- the page is closed
            browser, page = page_of(p, lab)
            page.locator("#unlock:enabled").wait_for()
            page.reload()
            page.locator("#unlock:enabled").wait_for()
            time.sleep(8)  # longer than a closed page is waited for
            check("a reloaded page stays", third.poll() is None)
            closed_at = time.monotonic()
            page.close()
            code = third.wait(40)
            waited = time.monotonic() - closed_at
            check(
                "closing the page ends the terminal's part",
                code == 0 and "The page was closed" in lab.said("third") and 5 < waited < 20,
                (code, waited),
            )
            check("protection goes on", lab.ping().get("mode") == "enforce")
            with contextlib.suppress(Exception):
                browser.close()

            # ---- the terminal window is closed
            fourth = lab.app("fourth")
            names.append("fourth")
            browser, page = page_of(p, lab)
            page.locator("#unlock:enabled").wait_for()
            # not its tree: the browser and the daemon are not attached to that window
            subprocess.run(["taskkill", "/F", "/PID", str(fourth.pid)], capture_output=True)
            page.wait_for_selector("text=No connection to boundkeep", timeout=20_000)
            check("without its terminal the page says so", page.locator("#unlock").is_disabled())
            check("protection goes on after that too", lab.ping().get("mode") == "enforce")
            page.close()
            with contextlib.suppress(Exception):
                browser.close()

        # ---- the end
        stopped = lab.cli("stop")
        check("boundkeep stop", stopped.returncode == 0 and "is stopped" in stopped.stdout, stopped)
        asked = json.loads(lab.hook("PreToolUse", lab.call("git status", "toolu_9")))
        check(
            "after it every call asks",
            asked["hookSpecificOutput"]["permissionDecision"] == "ask",
            asked,
        )
        log = [
            json.loads(line)
            for line in (lab.home / "logs" / "audit.jsonl").read_text("utf-8").splitlines()
        ]
        stops = [r.get("reason") for r in log if r["event"] == "daemon" and r["action"] == "stop"]
        check("the log says who stopped it", stops == ["boundkeep stop"], stops)
        serve_log = (lab.home / "logs" / "serve.log").read_text("utf-8")
        check("the background log has the start", "listening on" in serve_log, serve_log)
    finally:
        lab.stop()
        time.sleep(1)
        rest = left_running(root)
        check("no process is left", not rest, rest)
        if check.failed:
            for name in names:
                print(f"--- {name}\n{lab.said(name)}")
        for _ in range(20):
            shutil.rmtree(root, ignore_errors=True)
            if not root.exists():
                break
            time.sleep(0.5)
    print(f"{check.count} checks, {check.failed} failed; left behind: {root.exists()}")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
