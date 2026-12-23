"""What the home page says: does the protection work (spec §11 "首页", revision 75; threats S6 and
S10 in docs/web-threat-model.md).

The checks are ``boundkeep doctor``'s own, those of them that start no program. Each install gets
one of five verdicts, the first that holds:

* ``off``: something about the hooks did not pass (``OFF``);
* ``unsure``: a check crashed, was not made, could not read what it needs, or failed for a reason
  that is in no list here;
* ``asks``: no daemon answers, or the policy cannot be read: every call asks;
* ``audit-only``: that mode;
* ``on``: every check was made and passed, the daemon answers, mode ``enforce``.

``on`` is never what is left over: it needs each of ``NEEDED`` to have been made. What is returned
is codes, the places of the installs, versions, counts and commands to run; nothing of a file's
content. Nothing here writes, opens the session database, or needs the console key.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Final, Literal

from boundkeep import __version__, background, doctor, hookcmd, install, paths, shortcut
from boundkeep.doctor import FAIL, WARN, Check, Layer
from boundkeep.scan import stats as scan_stats
from boundkeep.settings_io import SettingsError

__all__ = ["HomeReader", "judge", "read_home"]

State = Literal["off", "unsure", "asks", "audit-only", "on"]
OFF: Final = frozenset({
    "hooks-disabled", "managed-disables", "managed-only", "settings-gone", "hooks-missing",
    "hook-event-missing", "hook-altered", "hook-matcher", "hook-command", "hook-other-home",
    "config-dir-unprotected",
})  # fmt: skip
ASKS: Final = frozenset({"daemon-unreachable", "daemon-unhealthy", "endpoint", "policy-unreadable"})
# a warning of doctor's that leaves open whether the hooks run at all
OPEN_WARNINGS: Final = frozenset({"managed-unreadable", "managed-unclear"})
# what another settings file of the same folder can do to the hooks of this one
FROM_OTHER_LAYERS: Final = frozenset({"hooks-disabled", "settings-unreadable", "settings-concern"})
NEEDED: Final = frozenset({"home", "endpoint", "policy", "daemon", "managed-settings", "settings"})
ORDER: Final[tuple[State, ...]] = ("off", "unsure", "asks", "audit-only", "on")
CACHE_S: Final = 2.0
MAX_SCAN_HOOKS: Final = 5  # reminders of installs whose hook does not run after a ``Read``


def judge(checks: Iterable[Check], mode: str | None) -> tuple[State, list[str]]:
    """The verdict of one install's checks, and the codes of what did not pass (worst first)."""
    found: dict[str, State] = {}
    made: set[str] = set()
    for check in checks:
        made.add(check.name.partition(":")[0])
        if check.status == FAIL:
            code = check.code or f"other:{check.name.partition(':')[0]}"
            found[code] = "off" if code in OFF else "asks" if code in ASKS else "unsure"
        elif check.status == WARN and check.code in OPEN_WARNINGS:
            found[check.code] = "unsure"
    if not made >= NEEDED:
        found["not-checked"] = "unsure"
    if found:
        codes = sorted(found, key=lambda code: ORDER.index(found[code]))
        return found[codes[0]], codes
    if mode == "enforce":
        return "on", []
    if mode == "audit-only":
        return "audit-only", []
    return "unsure", ["mode-unknown"]


# --------------------------------------------------------------------------------------------
# Commands to run
# --------------------------------------------------------------------------------------------


def init_command(record: install.InstallRecord) -> str:
    """``boundkeep init`` with the options this install was made with."""
    words = ["boundkeep init"]
    if record.scope == "user":
        words.append("--scope user")
    else:
        folder = install.project_folder(record.settings_path)
        words.append(f"--project-dir {install.quoted(folder)}")
    if install.has_web_approval(record):
        words.append("--web-approval")
    if os.path.basename(record.hook_command).lower().startswith("boundkeep-hook"):
        words.append(f"--hook-style {hookcmd.STYLE_LAUNCHER}")
    return " ".join(words)


def _command_for(code: str, record: install.InstallRecord | None) -> str | None:
    """What most likely puts ``code`` right; None: ``boundkeep doctor`` says more."""
    if code in ("daemon-unreachable", "daemon-unhealthy"):
        return "boundkeep app" if os.name == "nt" else "boundkeep serve"
    if record is not None and (
        code in OFF - {"hooks-disabled", "managed-disables", "managed-only"}
        or code in ("hook-files-changed", "settings-bom", "endpoint", "config-dir-elsewhere")
    ):
        return init_command(record)
    return None


# --------------------------------------------------------------------------------------------
# Looking
# --------------------------------------------------------------------------------------------


def _common_checks(home: str) -> tuple[list[Check], dict[str, str]]:
    """The checks that are the same for every install, and what the daemon says of itself."""
    checks = doctor._guard("home", lambda: doctor.check_files(home))
    endpoint_checks, endpoint = doctor._guard_endpoint(home)
    checks += endpoint_checks
    checks += doctor._guard("policy", lambda: doctor.check_policy(home))
    said: list[str] = []

    def ask() -> list[Check]:
        found, text = doctor.ask_daemon(endpoint)
        said.append(text)
        return found

    checks += doctor._guard("daemon", ask)
    checks += doctor._guard("managed-settings", doctor.check_managed_settings)
    status = background.status_fields(said[0]) if said and said[0] else {}
    if "policy_error" in status:  # what the daemon has loaded counts, not only the file
        why = "the daemon cannot use the policy"
        checks.append(Check("policy", FAIL, why, code="policy-unreadable"))
    return checks, status


def _install_checks(
    record: install.InstallRecord,
    records: list[install.InstallRecord],
    user_path: str,
    elsewhere: bool,
) -> list[Check]:
    """The settings files that decide whether the hooks of ``record`` run. ``user_path``: the
    user's settings file that a Claude Code started from here reads; ``elsewhere``: no user-level
    install is in it."""
    layers = [doctor.load_layer(record.scope, record.settings_path)]
    checks: list[Check] = []
    if record.scope != "user":
        local = os.path.join(os.path.dirname(record.settings_path), "settings.local.json")
        layers += [doctor.load_layer("user", user_path), doctor.load_layer("local", local)]
    elif elsewhere:
        # Claude Code reads another file than the one the hooks are in (review MH-1). With the
        # variable set that is certain for whatever starts like this process; without it, a
        # terminal that sets the variable is protected and everything else is not.
        told = bool(_usable(os.environ).get("CLAUDE_CONFIG_DIR"))
        code = "config-dir-unprotected" if told else "config-dir-elsewhere"
        why = f"Claude Code reads {user_path}, not the file the hooks are in"
        checks.append(Check("settings:user", FAIL, why, code=code))
    for layer in layers:
        own = layer.path == record.settings_path
        known = record if own else install.find_record(records, layer.path)

        def look(layer: Layer = layer, known: Any = known) -> list[Check]:
            return doctor.check_layer(layer, known)

        for check in doctor._guard(f"settings:{layer.name}", look):
            # another file's own install is judged by itself; here only what reaches these hooks
            if own or check.status != FAIL or check.code in FROM_OTHER_LAYERS | {"crashed"}:
                checks.append(check)
    return checks


def _shown(record: install.InstallRecord) -> dict[str, Any]:
    user = record.scope == "user"
    folder = None if user else install.project_folder(record.settings_path)
    return {"scope": record.scope, "path": record.settings_path, "folder": folder}


def read_home(home: str) -> dict[str, Any]:
    """Everything the home page shows but what comes from the log. Never raises for what it looks
    at: that becomes a code."""
    common, status = _common_checks(home)
    mode = status.get("mode")
    # config-dir compares the daemon with this process; ``_notes`` compares it with the install
    warnings = sum(
        check.status == WARN and check.code not in OPEN_WARNINGS and check.name != "config-dir"
        for check in common
    )
    notes: list[dict[str, Any]] = []
    installs: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    user: install.InstallRecord | None = None
    records: list[install.InstallRecord] = []
    problem: str | None = None
    try:
        records = install.load_manifest(paths.manifest_file(home))
    except (SettingsError, OSError):
        problem = "manifest-unreadable"
    # what Claude Code reads when it is started with the environment of this process
    user_path = install.resolve_settings_path("user", cwd=home, env=_usable(os.environ))
    current = [r for r in records if r.scope == "user" and _same(r.settings_path, user_path)]
    for record in records:
        folder = install.project_folder(record.settings_path)
        if record.scope != "user" and not os.path.isdir(folder):
            command = install.uninstall_command(record.scope, record.settings_path)
            stale.append({**_shown(record), "command": command})
            continue
        if record.scope == "user":
            user = current[0] if current else record
        checks = _install_checks(record, records, user_path, not current)
        warnings += sum(check.status == WARN for check in checks)
        state, codes = judge([*common, *checks], mode)
        reasons = [{"code": code, "command": _command_for(code, record)} for code in codes]
        installs.append({**_shown(record), "state": state, "reasons": reasons})
    # the user-level install speaks for everything, the one Claude Code reads before another;
    # without one, the worst of the others
    installs.sort(
        key=lambda i: (
            i["scope"] != "user",
            i["scope"] == "user" and not _same(i["path"], user_path),
            ORDER.index(i["state"]),
            i["path"],
        )
    )
    if installs:
        first = installs[0]
        state, reasons = first["state"], first["reasons"]
    else:
        code = problem or "not-installed"
        state = "unsure" if problem else "off"
        here = "boundkeep app" if os.name == "nt" else "boundkeep init"
        reasons = [{"code": code, "command": "boundkeep doctor" if problem else here}]
    notes += _notes(home, status, user, records)
    if mode == "audit-only" and state == "audit-only":
        notes.append({"code": "enforce", "command": "boundkeep mode enforce"})
    if warnings:
        notes.append({"code": "warnings", "count": warnings, "command": "boundkeep doctor"})
    return {
        "state": state,
        "reasons": reasons,
        "installs": installs,
        "stale": stale,
        "notes": notes,
        "mode": mode,
        "version": __version__,
    }


def _same(a: str, b: str) -> bool:
    return paths.same_file(a, b)


def _usable(env: Mapping[str, str]) -> dict[str, str]:
    """``env`` without a CLAUDE_CONFIG_DIR that is no absolute path (it would raise)."""
    value = env.get("CLAUDE_CONFIG_DIR", "")
    keep = not value or os.path.isabs(value)
    return dict(env) if keep else {k: v for k, v in env.items() if k != "CLAUDE_CONFIG_DIR"}


def _notes(
    home: str,
    status: Mapping[str, str],
    user: install.InstallRecord | None,
    records: list[install.InstallRecord],
) -> list[dict[str, Any]]:
    """What is good to know and changes no verdict."""
    notes: list[dict[str, Any]] = []
    stop = "boundkeep stop"
    if status:
        running = status.get("version")
        if running is None:
            notes.append({"code": "version-unknown", "installed": __version__, "command": stop})
        elif running != __version__:
            note = {"code": "version", "daemon": running, "installed": __version__}
            notes.append({**note, "command": stop})
        theirs = status.get("config_dir", "-")
        usual = os.path.join(os.path.expanduser("~"), ".claude")
        wanted = os.path.dirname(user.settings_path) if user is not None else usual
        if user is not None and not paths.same_file(usual if theirs == "-" else theirs, wanted):
            notes.append({"code": "config-dir", "command": stop})
        if status.get("llm_key") == "missing":
            notes.append({"code": "llm-key", "command": None})
        console_open = status.get("web_console", "closed") not in ("closed", "-")
        if console_open and status.get("llm", "none") not in ("none", "-"):
            notes.append({"code": "llm-paused", "command": None})
        if console_open and records and not any(map(install.has_web_approval, records)):
            command = f"{init_command(user or records[0])} --web-approval"
            notes.append({"code": "no-approval-hook", "command": command})
        notes += _scan_notes(home, status.get("scan", "off"), user, records)
        marks = status.get("project_marks", "0")
        if marks.isdigit() and int(marks):
            command = "boundkeep taint list"
            notes.append({"code": "marks", "count": int(marks), "command": command})
    try:
        for path, state in shortcut.states(home):
            if state == "changed":
                notes.append({"code": "icon-changed", "path": path, "command": None})
        for path in shortcut.twins(home)[:5]:
            notes.append({"code": "icon-twin", "path": path, "command": None})
    except shortcut.ShortcutError:
        notes.append({"code": "icons-unreadable", "command": None})
    return notes


def _scan_notes(
    home: str,
    scan: str,
    user: install.InstallRecord | None,
    records: list[install.InstallRecord],
) -> list[dict[str, Any]]:
    """The content scan (revision 78) decides nothing, so it never changes the verdict: only that
    no hook runs after a ``Read`` (turned on without another ``init``), that it does not work, or
    that most documents were not scanned."""
    if scan in ("off", "-"):
        return []
    notes: list[dict[str, Any]] = []
    # the user-level hooks run in every folder
    for record in [user] if user is not None else records:
        layer = doctor.load_layer(record.scope, record.settings_path)
        if doctor.reads_reach_us(layer) is False:
            note = {"code": "scan-no-hook", "path": record.settings_path}
            notes.append({**note, "command": init_command(record)})
    del notes[MAX_SCAN_HOOKS:]
    state, _, why = scan.partition(":")
    if state == "unavailable":
        note = {"code": "scan-unavailable", "why": doctor.scan_words(why)}
        notes.append({**note, "command": "boundkeep doctor"})
    counts = scan_stats.count(home)
    if counts.mostly_missed:
        due = counts.scanned + counts.missed
        missed = {"code": "scan-missed", "count": counts.missed, "due": due}
        notes.append({**missed, "days": scan_stats.DAYS, "command": "boundkeep doctor"})
    return notes


class HomeReader:
    """``read_home`` for the web viewer: one look at a time, kept for two seconds."""

    def __init__(
        self,
        home: str,
        *,
        read: Callable[[str], dict[str, Any]] = read_home,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._home, self._read, self._clock = home, read, clock
        self._mutex = threading.Lock()
        self._kept: tuple[float, dict[str, Any]] | None = None

    def __call__(self) -> dict[str, Any]:
        with self._mutex:
            kept = self._kept
            if kept is None or self._clock() - kept[0] > CACHE_S:
                try:
                    found = self._read(self._home)
                except Exception:  # noqa: BLE001 - a look that fails must not read as "protected"
                    found = {
                        "state": "unsure",
                        "reasons": [{"code": "crashed", "command": "boundkeep doctor"}],
                        "installs": [],
                        "stale": [],
                        "notes": [],
                        "mode": None,
                        "version": __version__,
                    }
                kept = self._kept = (self._clock(), found)
            return kept[1]
