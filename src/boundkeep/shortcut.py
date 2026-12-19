"""The boundkeep icon on the desktop and in the start menu (spec §11 "一键启动与首页", revision 75;
threats S2, S3, S8 in docs/web-threat-model.md). Windows only.

``boundkeep app --shortcut`` makes it. It starts this interpreter with ``-E -P -m boundkeep --home
<home> app``, in boundkeep's own directory. What was made is noted in ``shortcuts.json``, path and
SHA-256: a file of the same name that is not what boundkeep made is neither overwritten nor
deleted, and the home page says when one was changed. An icon somebody else prepared is a program
the user starts with a double click, so the built-in rule ``protect-guard-shortcut``
(``daemon.pipeline``) keeps tool calls away from these names.

The folders come from the system (``SHGetKnownFolderPath``): the desktop can be inside OneDrive.
The file is written with the shell's own ``IShellLink``, called through ctypes: no dependency, no
PowerShell, and any path the user's account can have.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import unicodedata
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from boundkeep import fsperm, lookalike, paths

NAME: Final = "boundkeep.lnk"
# inside the package, which ``protect-guard-code`` covers (drawn by scripts/make_icon.py)
PICTURE: Final = os.path.join(os.path.dirname(__file__), "web", "static", "boundkeep.ico")
MAX_BYTES: Final = 64 * 1024  # an icon is about 2 KB; more is not one of ours
MAX_LISTED: Final = 2000  # names of one folder that are looked at for a file that looks the same
_VERSION: Final = 1
_DESKTOP: Final = "B4BFCC3A-DB2C-424C-B029-7FE99A87C641"
_START_MENU: Final = "625B53C3-AB48-4EC1-BA1F-A1EF4146FC19"
_PROGRAMS: Final = "A77F5D77-2E2B-44C3-A6A2-ABA601054A51"  # the "all apps" list inside it
_DONT_VERIFY: Final = 0x4000

State = Literal["ok", "changed", "missing"]


class ShortcutError(Exception):
    """The icons cannot be made (the message is for the user)."""


@dataclass(frozen=True)
class Made:
    """An icon boundkeep made."""

    path: str
    sha256: str


# --------------------------------------------------------------------------------------------
# Where
# --------------------------------------------------------------------------------------------


def _system_folder(ident: str) -> str | None:
    """A known folder of the current user, as the system has it; None when it cannot be told."""
    if sys.platform != "win32":
        return None
    shell32 = ctypes.WinDLL("shell32")
    ole32 = ctypes.WinDLL("ole32")
    get = shell32.SHGetKnownFolderPath
    get.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    get.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None
    found = ctypes.c_wchar_p()
    try:
        if get(uuid.UUID(ident).bytes_le, _DONT_VERIFY, None, ctypes.byref(found)) != 0:
            return None
        return found.value or None
    finally:
        ole32.CoTaskMemFree(found)


def icon_folders() -> list[str]:
    """Where the icons go: the desktop and the programs list of the start menu."""
    return [path for path in (_system_folder(_DESKTOP), _system_folder(_PROGRAMS)) if path]


def desktop_and_menu() -> tuple[str | None, str | None]:
    """The desktop and the start menu of the user, as the system has them. Never raises."""
    try:
        return _system_folder(_DESKTOP), _system_folder(_START_MENU)
    except (OSError, AttributeError, ValueError):
        return None, None


def guarded_folders() -> list[str]:
    """The folders whose ``boundkeep*`` files the built-in rule protects. Never raises."""
    return [path for path in desktop_and_menu() if path]


# --------------------------------------------------------------------------------------------
# What
# --------------------------------------------------------------------------------------------


def interpreter() -> str:
    """This interpreter, with a console: the codes of the web console are typed into it."""
    folder, name = os.path.split(os.path.abspath(sys.executable))
    if name.lower() == "pythonw.exe":
        with_console = os.path.join(folder, "python.exe")
        if os.path.isfile(with_console):
            return with_console
    return os.path.join(folder, name)


def arguments(home: str) -> str:
    """What the icon passes to the interpreter. ``-E -P``: as in ``background.serve_argv``."""
    return subprocess.list2cmdline(["-E", "-P", "-m", "boundkeep", "--home", home, "app"])


def _shell_link(target: str, args: str, folder: str, save_as: str) -> None:
    """Write a ``.lnk`` with the shell's ``IShellLinkW`` and ``IPersistFile`` (``OSError``)."""
    if sys.platform != "win32":
        raise OSError("icons are made on Windows only")
    ole32 = ctypes.OleDLL("ole32")  # a failing HRESULT raises OSError
    link_class = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le
    link_iid = uuid.UUID("000214F9-0000-0000-C000-000000000046").bytes_le
    file_iid = uuid.UUID("0000010B-0000-0000-C000-000000000046").bytes_le

    def method(this: ctypes.c_void_p, index: int, *types: Any) -> Any:
        """Method ``index`` of the COM object ``this`` (a pointer to a pointer to its table)."""
        table = ctypes.cast(this, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        call = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, *types)(table[index])
        return lambda *values: call(this, *values)

    def release(this: ctypes.c_void_p) -> None:
        table = ctypes.cast(this, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(table[2])(this)

    text = ctypes.c_wchar_p
    ole32.CoInitializeEx(None, 2)  # COINIT_APARTMENTTHREADED
    link, file = ctypes.c_void_p(), ctypes.c_void_p()
    try:
        ole32.CoCreateInstance(link_class, None, 1, link_iid, ctypes.byref(link))
        method(link, 20, text)(target)  # SetPath
        method(link, 11, text)(args)  # SetArguments
        method(link, 9, text)(folder)  # SetWorkingDirectory
        method(link, 7, text)("boundkeep")  # SetDescription
        if os.path.isfile(PICTURE):
            method(link, 17, text, ctypes.c_int)(PICTURE, 0)  # SetIconLocation
        method(link, 0, ctypes.c_char_p, ctypes.c_void_p)(file_iid, ctypes.byref(file))
        method(file, 6, text, ctypes.c_int)(save_as, 0)  # IPersistFile::Save, not remembered
    finally:
        for this in (file, link):
            if this:
                release(this)
        ole32.CoUninitialize()


def _icon_bytes(home: str) -> bytes:
    """The icon for ``home`` as the shell writes it (by way of a file in boundkeep's directory)."""
    tmp = os.path.join(home, f"icon-{uuid.uuid4().hex}.lnk")
    try:
        _shell_link(interpreter(), arguments(home), home, tmp)
        with open(tmp, "rb") as handle:
            return handle.read()
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


# --------------------------------------------------------------------------------------------
# The record
# --------------------------------------------------------------------------------------------


def read_record(home: str) -> list[Made]:
    """The icons boundkeep made. A missing file is none; one that cannot be read raises
    ``ShortcutError``."""
    path = paths.shortcuts_file(home)
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return []
    except (OSError, ValueError, RecursionError) as exc:
        raise ShortcutError(f"{path} cannot be read ({type(exc).__name__})") from None
    entries = data.get("shortcuts") if isinstance(data, dict) else None
    if not isinstance(entries, list) or data.get("version") != _VERSION:
        raise ShortcutError(f"{path} is not what boundkeep writes")
    out = []
    for entry in entries:
        where = entry.get("path") if isinstance(entry, dict) else None
        digest = entry.get("sha256") if isinstance(entry, dict) else None
        if not isinstance(where, str) or not isinstance(digest, str):
            raise ShortcutError(f"{path} is not what boundkeep writes")
        out.append(Made(where, digest))
    return out


def _write_record(home: str, made: Sequence[Made]) -> None:
    path = paths.shortcuts_file(home)
    data = {
        "version": _VERSION,
        "shortcuts": [{"path": m.path, "sha256": m.sha256} for m in made],
    }
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    os.replace(tmp, path)
    fsperm.ensure_private_file(path)


def _digest(path: str) -> str | None:
    """The SHA-256 of a file; None: there is none. Anything that is not a small ordinary file (a
    link, a folder, something unreadable) has a digest nothing has."""
    if not os.path.lexists(path):
        return None
    try:
        if os.path.islink(path) or os.path.getsize(path) > MAX_BYTES:
            return ""
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read(MAX_BYTES + 1)).hexdigest()
    except OSError:
        return ""


def states(home: str) -> list[tuple[str, State]]:
    """Each icon boundkeep made, and whether it is still what was made. Raises
    ``ShortcutError`` when the record cannot be read."""
    out: list[tuple[str, State]] = []
    for made in read_record(home):
        digest = _digest(made.path)
        out.append(
            (
                made.path,
                "missing" if digest is None else "ok" if digest == made.sha256 else "changed",
            )
        )
    return out


def resembles(name: str) -> bool:
    """Does ``name`` (of a file, without its ending) begin like ``boundkeep`` to the eye? Without
    the characters nobody sees, and with one that can pass for an ASCII one standing for any."""
    shown = [ch for ch in unicodedata.normalize("NFKC", name) if not lookalike.hidden(ch)]
    text = "".join("?" if lookalike.lookalikes(ch) else ch for ch in shown).strip().casefold()
    text = text.replace("0", "o").replace("rn", "m")
    wanted = "boundkeep"
    if len(text) < len(wanted):
        return False
    same = sum(a == b for a, b in zip(text, wanted, strict=False))
    return same >= 3 and all(a in (b, "?") for a, b in zip(text, wanted, strict=False))


def twins(home: str) -> list[str]:
    """Files on the desktop and in the programs list that look like boundkeep's icon and are none
    that boundkeep made (review MH-4). Looks at ``MAX_LISTED`` names. Raises ``ShortcutError``."""
    own = {os.path.normcase(made.path) for made in read_record(home)}
    out: list[str] = []
    for folder in icon_folders():
        try:
            names = sorted(os.listdir(folder)[:MAX_LISTED])
        except OSError:
            continue
        for name in names:
            stem, ending = os.path.splitext(name)
            path = os.path.join(folder, name)
            if not ending or os.path.normcase(path) in own or not resembles(stem):
                continue
            if os.path.isfile(path):
                out.append(path)
    return out


# --------------------------------------------------------------------------------------------
# Making and removing
# --------------------------------------------------------------------------------------------


def create(home: str, folders: Sequence[str]) -> list[str]:
    """Make (or renew) the icon in each of ``folders``; the paths. All of them are looked at before
    the first is written: a file there that is not what boundkeep made is left alone, and then
    nothing is made. Raises ``ShortcutError``."""
    if not folders:
        raise ShortcutError("the system did not say where the desktop and the start menu are")
    known = {os.path.normcase(made.path): made for made in read_record(home)}
    targets = [os.path.join(folder, NAME) for folder in folders]
    for target in targets:
        digest, made = _digest(target), known.get(os.path.normcase(target))
        if digest is not None and (made is None or digest != made.sha256):
            why = "was changed since boundkeep made it" if made else "was not made by boundkeep"
            raise ShortcutError(
                f"{target} {why}. It is left as it is: look where it leads (its properties), and "
                "delete it yourself if you do not need it"
            )
    try:
        fsperm.ensure_private_dir(home)
        data = _icon_bytes(home)
        digest = hashlib.sha256(data).hexdigest()
        for target in targets:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            # noted first: a run that stops half-way must not leave an icon nobody knows
            old = known.get(os.path.normcase(target))
            known[os.path.normcase(target)] = Made(target, digest)
            _write_record(home, list(known.values()))
            if old is not None and _digest(target) == old.sha256:
                os.unlink(target)
            with open(target, "xb") as handle:
                handle.write(data)
    except OSError as exc:
        raise ShortcutError(f"the icon could not be written ({exc})") from exc
    return targets


def remove(home: str) -> tuple[list[str], list[str]]:
    """Delete the icons that are still what boundkeep made: (deleted, left because they were
    changed or could not be deleted). Raises ``ShortcutError`` when the record cannot be read."""
    gone: list[str] = []
    left: list[Made] = []
    for made in read_record(home):
        digest = _digest(made.path)
        if digest is None:
            continue
        if digest == made.sha256:
            try:
                os.unlink(made.path)
            except OSError:
                left.append(made)
            else:
                gone.append(made.path)
        else:
            left.append(made)
    if gone or left:
        _write_record(home, left)
    if not left:
        with contextlib.suppress(OSError):
            os.unlink(paths.shortcuts_file(home))
    return gone, [made.path for made in left]
