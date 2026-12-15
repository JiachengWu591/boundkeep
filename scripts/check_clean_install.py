"""Install a built wheel into fresh environments and run the user's first steps (release step R).

    python scripts/check_clean_install.py --wheel dist/boundkeep-0.1.0-py3-none-any.whl
    python scripts/check_clean_install.py --wheel ... --python C:\\path\\to\\python3.11.exe --pipx

For each interpreter: a new virtual environment, ``pip install`` of the wheel (dependencies come from
PyPI), then, with a throwaway user profile and project and no LLM key in the environment:

1. ``boundkeep --version`` is the wheel's version;
2. ``init`` into a project whose ``.claude/settings.json`` already holds the user's own settings,
   and into one without settings;
3. ``boundkeep test`` on the policy ``init`` wrote: 0 failures;
4. ``boundkeep serve``; the hook command ``init`` registered, fed the events Claude Code would send:
   reading ``.env`` is denied, ``git status`` gets no decision; ``boundkeep log`` shows the deny;
5. ``uninstall``: the user's settings file is byte-for-byte what it was, the created one is gone;
6. ``pip install "<wheel>[web]"`` and ``boundkeep web --help``.

``--pipx`` also installs pipx into a scratch environment and checks ``pipx install <wheel>``.
Everything happens in a new temporary directory, removed at the end; nothing outside it is written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

WINDOWS = sys.platform == "win32"
USER_SETTINGS = '{\n  "permissions": {\n    "allow": ["Bash(ls:*)"]\n  },\n  "model": "sonnet"\n}\n'


class Failure(Exception):
    pass


def bindir(venv: Path) -> Path:
    return venv / ("Scripts" if WINDOWS else "bin")


def exe(venv: Path, name: str) -> str:
    return str(bindir(venv) / (name + (".exe" if WINDOWS else "")))


def failing_tests(output: str, limit: int = 40) -> str:
    """The failing tests of a ``boundkeep test`` run and why, and how many per tool: the first
    lines of them (the output's tail is all passes). The second dry run of the release workflow
    failed 42 of 1158 on one of three Python versions and its log showed none of them."""
    lines = output.splitlines()
    failed = [line.strip() for line in lines if "[FAIL]" in line]
    tools = Counter(m.group(1) for line in failed if (m := re.search(r"#\d+ (\w+)", line)))
    kept = [line.rstrip() for line in lines if "[FAIL]" in line or line.lstrip().startswith("why:")]
    more = f"\n  ... and {len(kept) - limit} more lines" if len(kept) > limit else ""
    return f"  failing tests by tool: {dict(tools)}\n" + "\n".join(kept[:limit]) + more


class Check:
    def __init__(self, wheel: Path, python: str, root: Path) -> None:
        self.wheel = wheel
        self.python = python
        self.root = root
        self.user = root / "user"
        self.user.mkdir(parents=True)
        keep = (
            "SystemRoot",
            "SYSTEMROOT",
            "PATH",
            "PATHEXT",
            "COMSPEC",
            "SystemDrive",
            "TEMP",
            "TMP",
        )
        self.env = {k: os.environ[k] for k in keep if k in os.environ}
        self.env.update(
            USERPROFILE=str(self.user), HOME=str(self.user), APPDATA=str(self.user),
            LOCALAPPDATA=str(self.user), PYTHONIOENCODING="utf-8", PIP_DISABLE_PIP_VERSION_CHECK="1",
        )  # fmt: skip
        self.lines: list[str] = []

    def run(self, argv: list[str], cwd: Path | None = None, timeout: float = 600,
            stdin: bytes | None = None, ok: bool = True) -> subprocess.CompletedProcess[bytes]:  # fmt: skip
        done = subprocess.run(
            argv, cwd=cwd or self.root, env=self.env, input=stdin, capture_output=True,
            timeout=timeout, check=False,
        )  # fmt: skip
        if ok and done.returncode != 0:
            text = (done.stdout + done.stderr).decode("utf-8", "replace")[-2000:]
            raise Failure(f"{' '.join(argv[:4])} exited with {done.returncode}:\n{text}")
        return done

    def note(self, text: str) -> None:
        self.lines.append(text)
        print(f"  {text}", flush=True)

    def main(self) -> None:
        venv = self.root / "venv"
        self.run([self.python, "-m", "venv", str(venv)])
        version = self.run([exe(venv, "python"), "-c", "import sys; print(sys.version.split()[0])"])
        self.note(f"python {version.stdout.decode().strip()}")
        self.run([exe(venv, "python"), "-m", "pip", "install", "-q", str(self.wheel)], timeout=900)
        bk = exe(venv, "boundkeep")
        expected = re.match(r"boundkeep-([^-]+)-", self.wheel.name)
        shown = self.run([bk, "--version"]).stdout.decode().strip()
        if not expected or shown != f"boundkeep {expected.group(1)}":
            raise Failure(f"--version says {shown!r}")
        self.note(shown)

        with_settings = self.root / "proj-a"
        without = self.root / "proj-b"
        for project in (with_settings, without):
            project.mkdir()
            (project / ".env").write_text("DEMO_TOKEN=not-a-real-secret\n", encoding="utf-8")
        (with_settings / ".claude").mkdir()
        settings = with_settings / ".claude" / "settings.json"
        settings.write_bytes(USER_SETTINGS.encode("utf-8"))
        before = settings.read_bytes()
        for project in (with_settings, without):
            self.run([bk, "init", "--project-dir", str(project)], cwd=project)
        self.note("init: two projects (one with the user's own settings)")

        done = self.run([bk, "test"], cwd=with_settings, ok=False)
        tested = done.stdout.decode("utf-8", "replace")
        last = [line for line in tested.splitlines() if "test(s) run" in line]
        if done.returncode != 0 or not last or not last[-1].endswith(" 0 failed"):
            said = last[-1].strip() if last else "no summary line"
            errors = done.stderr.decode("utf-8", "replace")[-500:]
            raise Failure(
                f"boundkeep test: {said} (exit code {done.returncode})\n"
                f"{failing_tests(tested)}\n{errors}".rstrip()
            )
        self.note(f"boundkeep test: {last[-1].strip()}")

        flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0  # type: ignore[attr-defined]
        daemon = subprocess.Popen(
            [bk, "serve"], cwd=with_settings, env=self.env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=flags,
        )  # fmt: skip
        try:
            self.wait_ready(venv)
            tool = "PowerShell" if WINDOWS else "Bash"
            read_env = "Get-Content .env" if WINDOWS else "cat .env"
            denied = self.hook(with_settings, tool, read_env)
            plain = self.hook(with_settings, tool, "git status")
            if denied.get("permissionDecision") != "deny":
                raise Failure(f"{read_env!r} was not denied: {denied}")
            if plain.get("permissionDecision") is not None:
                raise Failure(f"'git status' got a decision: {plain}")
            self.note(f"hook: {read_env!r} denied ({denied.get('permissionDecisionReason')}); "
                      "'git status' no decision")  # fmt: skip
            log = self.run([bk, "log", "--tail", "2"], cwd=with_settings).stdout.decode()
            if "deny" not in log:
                raise Failure(f"the log does not show the deny:\n{log}")
            self.note("log: the deny is recorded")
        finally:
            if WINDOWS:
                daemon.send_signal(signal.CTRL_BREAK_EVENT)  # type: ignore[attr-defined]
            else:
                daemon.send_signal(signal.SIGTERM)
            try:
                daemon.wait(timeout=30)
            except subprocess.TimeoutExpired:
                daemon.kill()

        for project in (with_settings, without):
            self.run([bk, "uninstall", "--project-dir", str(project)], cwd=project)
        if settings.read_bytes() != before:
            raise Failure("uninstall left the user's settings.json different from before init")
        if (without / ".claude" / "settings.json").exists():
            raise Failure("uninstall left the settings.json that init had created")
        self.note(
            "uninstall: the user's settings.json is byte-for-byte as before; the created one is gone"
        )

        self.run(
            [exe(venv, "python"), "-m", "pip", "install", "-q", f"{self.wheel}[web]"], timeout=900
        )
        self.run([bk, "web", "--help"])
        self.note('pip install "...[web]" and boundkeep web --help')

    def wait_ready(self, venv: Path) -> None:
        probe = (
            "import sys; from boundkeep import protocol; from boundkeep.ipc import client, endpoint;"
            "e = endpoint.read_endpoint(sys.argv[1]); r = protocol.new_request_id();"
            "a = client.call(e, protocol.encode_request(protocol.EVENT_PING, {}, r), timeout_s=2.0);"
            "print(protocol.decode_response(a, r).reason)"
        )
        endpoint = str(self.user / ".boundkeep" / "endpoint.json")
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            done = self.run([exe(venv, "python"), "-c", probe, endpoint], ok=False, timeout=30)
            status = done.stdout.decode("utf-8", "replace")
            if done.returncode == 0 and (not WINDOWS or "powershell=ready" in status):
                return
            time.sleep(0.3)
        raise Failure("the daemon did not become ready")

    def hook(self, project: Path, tool: str, command: str) -> dict[str, object]:
        settings = json.loads((project / ".claude" / "settings.json").read_text(encoding="utf-8"))
        entry = settings["hooks"]["PreToolUse"][-1]["hooks"][0]
        event = {
            "session_id": "00000000-0000-4000-8000-0000000c1ea1",
            "transcript_path": str(self.user / "t.jsonl"),
            "cwd": str(project),
            "permission_mode": "default",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": {"command": command, "description": "check"},
            "tool_use_id": f"toolu_check_{abs(hash(command))}",
        }
        old_env = self.env
        self.env = {**old_env, "CLAUDE_PROJECT_DIR": str(project)}
        try:
            done = self.run([entry["command"], *entry["args"]], cwd=project,
                            stdin=json.dumps(event).encode("utf-8"), timeout=60)  # fmt: skip
        finally:
            self.env = old_env
        out = done.stdout.decode("ascii").strip()
        return json.loads(out).get("hookSpecificOutput", {}) if out else {}

    def pipx(self) -> None:
        tools = self.root / "pipx-tool"
        self.run([self.python, "-m", "venv", str(tools)])
        self.run([exe(tools, "python"), "-m", "pip", "install", "-q", "pipx"], timeout=900)
        # the backend is named: else pipx first runs any uv it finds on PATH, and where that is a
        # version manager's shim (mise) it never returns in this environment (2026-12-15)
        self.env.update(
            PIPX_HOME=str(self.root / "pipx-home"), PIPX_BIN_DIR=str(self.root / "pipx-bin"),
            PIPX_DEFAULT_BACKEND="pip",
        )  # fmt: skip
        self.run([exe(tools, "python"), "-m", "pipx", "install", str(self.wheel)], timeout=900)
        shown = self.run([str(Path(self.env["PIPX_BIN_DIR"]) / ("boundkeep.exe" if WINDOWS else "boundkeep")),
                          "--version"]).stdout.decode().strip()  # fmt: skip
        self.note(f"pipx install: {shown}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--wheel", type=Path, required=True)
    p.add_argument("--python", action="append", help="interpreter(s) to test; default: this one")
    p.add_argument(
        "--pipx", action="store_true", help="also check pipx install (with the first interpreter)"
    )
    args = p.parse_args()
    wheel = args.wheel.resolve()
    if not wheel.is_file() or wheel.suffix != ".whl":
        p.error(f"not a wheel: {wheel}")
    failed = 0
    for i, python in enumerate(args.python or [sys.executable]):
        # resolve(): the long spelling. Where TEMP is spelled with an 8.3 short name (GitHub's
        # windows runner: C:\Users\RUNNER~1\...), a package installed under that spelling cannot
        # be protected by a rule, the daemon calls the policy unusable and every call asks (the
        # first dry run of the release workflow, 2026-12-09; docs/release-checklist.md section 4)
        root = Path(tempfile.mkdtemp(prefix="bk-install-")).resolve()
        print(f"{python}:", flush=True)
        check = Check(wheel, python, root)
        try:
            check.main()
            if args.pipx and i == 0:
                check.pipx()
            print("  ok", flush=True)
        except (Failure, subprocess.TimeoutExpired) as exc:
            failed += 1
            print(f"  FAILED: {exc}", flush=True)
        finally:
            if root.name.startswith("bk-install-"):
                shutil.rmtree(root, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
