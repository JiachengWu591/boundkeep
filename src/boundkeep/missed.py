"""Tool calls the daemon never saw (spec §7, revision 76; review MH-3).

While the daemon is stopped, not started yet or too busy to take a request, the hook client answers
``ask`` and the user may approve. The daemon then knows nothing of the call: a session that read a
web page meanwhile would count as one that has read nothing untrusted. So the hook client leaves a
small file per such call in ``~/.boundkeep/missed/`` and the daemon takes them in when it starts and
while it runs, before it forgets them.

What a file holds: the session, the tool, the working directory and the project directory, and for a
tool that writes a file its path. No command, no content, no address. The same call again (same
session, tool and places) is the same file, and past ``MAX_FILES`` one file stands for everything.

Only the failing path of the hook client loads this module. Standard library only.
"""

from __future__ import annotations

import json
import os

from boundkeep import paths

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Mapping
    from typing import Any

MAX_FILES = 500
MAX_VALUE_CHARS = 4096
MAX_FILE_BYTES = 64 * 1024
OVERFLOW = "overflow.json"  # more calls than were written down: every session may be concerned
_FIELDS = ("session_id", "tool_name", "cwd", "project_dir")
_PATH_FIELDS = ("file_path", "notebook_path")  # only of the tool input


def _clean(event: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in _FIELDS:
        value = event.get(name)
        if isinstance(value, str) and value:
            out[name] = value[:MAX_VALUE_CHARS]
    given = event.get("tool_input")
    if isinstance(given, dict):
        for name in _PATH_FIELDS:
            value = given.get(name)
            if isinstance(value, str) and value:
                out["tool_input"] = {name: value[:MAX_VALUE_CHARS]}
    return out


def note(event: Mapping[str, Any], home: str | None = None) -> bool:
    """Write down a call the daemon did not see. False: it could not be written. Never raises."""
    try:
        base = home if home is not None else paths.home_dir()
        if not os.path.isdir(base):
            return False  # boundkeep is not set up: nothing to come back to
        folder = paths.missed_dir(base)
        try:  # noqa: SIM105 - contextlib would be one more import
            os.mkdir(folder, 0o700)
        except FileExistsError:
            pass
        import hashlib

        data = json.dumps(_clean(event), ensure_ascii=True, sort_keys=True).encode("ascii")
        name = hashlib.sha256(data).hexdigest()[:32] + ".json"
        there = os.listdir(folder)
        if name in there or OVERFLOW in there:
            return True
        if len(there) >= MAX_FILES:
            name, data = OVERFLOW, b"{}"
        # written under another name first: the daemon never sees half a file
        draft = os.path.join(folder, f"{os.getpid()}-{name}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(draft, flags, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        os.replace(draft, os.path.join(folder, name))
        return True
    except Exception:  # noqa: BLE001 - the answer ("ask") does not depend on it
        return False


def waiting(home: str) -> list[str]:
    """The files that are there, drafts of a hook that did not finish included. Never raises."""
    try:
        return sorted(os.listdir(paths.missed_dir(home)))
    except OSError:
        return []


def read(home: str, name: str) -> dict[str, Any] | None:
    """One of them, as ``note`` wrote it; None when it is not (then nothing is known of it)."""
    if not name.endswith(".json") or name == OVERFLOW:
        return None
    try:
        with open(os.path.join(paths.missed_dir(home), name), "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
        parsed = json.loads(raw.decode("ascii")) if len(raw) <= MAX_FILE_BYTES else None
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("session_id"), str):
        return None
    return parsed


def forget(home: str, name: str) -> None:
    try:  # noqa: SIM105
        os.unlink(os.path.join(paths.missed_dir(home), name))
    except OSError:
        pass
