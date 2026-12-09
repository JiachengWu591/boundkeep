"""uninstall puts a user's own settings file back byte for byte (spec §5.1, revision 67).

Release step R found that uninstall rewrote the user's settings in the file's detected style: the
same settings, but a hand-written one-line array came back on several lines. Now init records its
backup of the original file (name and SHA-256) and uninstall writes those bytes back when the
settings without boundkeep's entries are exactly the original ones. Otherwise, and for anything
that does not check out, the old behaviour stays.

Everything runs through the real CLI against ``Machine`` (tests/e2e/test_cli_flow.py): a throwaway
user profile and project, so neither the real ~/.boundkeep nor ~/.claude is touched.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from boundkeep import install
from boundkeep.settings_io import SettingsError
from tests.e2e.test_cli_flow import Machine

pytestmark = pytest.mark.e2e

PRETTY = "\n".join(
    [
        "{",
        '  "permissions": {',
        '    "allow": ["Bash(ls:*)", "Read"]',  # one line, as people write it by hand
        "  },",
        '  "model": "sonnet"',
        "}",
        "",
    ]
)
LAYOUTS = {
    "pretty": PRETTY.encode("utf-8"),
    "crlf": PRETTY.replace("\n", "\r\n").encode("utf-8"),
    "bom": b"\xef\xbb\xbf" + PRETTY.encode("utf-8"),
    "tabs": b'{\n\t"model": "sonnet",\n\t"env": {"A": "1"}\n}',  # no trailing newline
    "compact": b'{"model":"sonnet","permissions":{"deny":["Read(./.env)"]}}',
    "empty": b"{}\n",
    "chinese": '{\n  "model": "sonnet",\n  "note": "守界"\n}\n'.encode(),
}


@pytest.fixture
def machine(tmp_path: Path) -> Machine:
    return Machine(tmp_path)


def _put(m: Machine, raw: bytes) -> None:
    m.settings.parent.mkdir(parents=True, exist_ok=True)
    m.settings.write_bytes(raw)


def _record(m: Machine) -> dict[str, Any]:
    manifest = json.loads((m.home / "installs.json").read_text(encoding="utf-8"))
    (item,) = manifest["installs"]
    return item  # type: ignore[no-any-return]


def _ok(result: Any) -> str:
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout  # type: ignore[no-any-return]


@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_uninstall_restores_the_original_bytes(machine: Machine, layout: str) -> None:
    raw = LAYOUTS[layout]
    _put(machine, raw)
    _ok(machine.init())
    assert machine.settings.read_bytes() != raw  # init added its entries
    original = _record(machine)["original"]
    assert original["sha256"] == hashlib.sha256(raw).hexdigest()
    assert (machine.home / "backups" / original["backup"]).read_bytes() == raw
    out = _ok(machine.cli("uninstall", "--project-dir", str(machine.project)))
    assert "back to the bytes" in out
    assert machine.settings.read_bytes() == raw


def test_running_init_again_keeps_the_first_original(machine: Machine) -> None:
    _put(machine, LAYOUTS["pretty"])
    _ok(machine.init())
    first = _record(machine)["original"]
    _ok(machine.init("--rotate-endpoint"))  # rewrites nothing in settings, keeps the record
    _ok(machine.init("--hook-style", "launcher"))  # changes the hook entries
    assert _record(machine)["original"] == first
    _ok(machine.cli("uninstall", "--project-dir", str(machine.project)))
    assert machine.settings.read_bytes() == LAYOUTS["pretty"]


def test_a_setting_changed_after_init_is_kept_and_the_layout_is_not_forced(
    machine: Machine,
) -> None:
    _put(machine, LAYOUTS["pretty"])
    _ok(machine.init())
    data = json.loads(machine.settings.read_text(encoding="utf-8"))
    data["model"] = "opus"  # the user's own change after init
    machine.settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    out = _ok(machine.cli("uninstall", "--project-dir", str(machine.project)))
    assert "keeps its current layout" in out
    after = json.loads(machine.settings.read_text(encoding="utf-8"))
    assert after == {"permissions": {"allow": ["Bash(ls:*)", "Read"]}, "model": "opus"}


def test_a_changed_backup_is_not_written_back(machine: Machine) -> None:
    _put(machine, LAYOUTS["pretty"])
    _ok(machine.init())
    backup = machine.home / "backups" / _record(machine)["original"]["backup"]
    backup.write_bytes(LAYOUTS["pretty"].replace(b"sonnet", b"opus"))  # hash no longer matches
    _ok(machine.cli("uninstall", "--project-dir", str(machine.project)))
    after = json.loads(machine.settings.read_text(encoding="utf-8"))
    assert after["model"] == "sonnet"  # the current settings, not the tampered copy


def test_a_restore_can_only_change_the_layout(machine: Machine) -> None:
    # A record whose backup and hash agree but hold other settings (a manifest edited by hand):
    # the content differs from what is left after removing boundkeep's entries, so it is not used.
    _put(machine, LAYOUTS["pretty"])
    _ok(machine.init())
    other = b'{"model": "sonnet", "permissions": {"allow": ["Bash(*)"]}}\n'
    name = "planted-settings.bak"
    (machine.home / "backups" / name).write_bytes(other)
    manifest_path = machine.home / "installs.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["installs"][0]["original"] = {
        "backup": name,
        "sha256": hashlib.sha256(other).hexdigest(),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _ok(machine.cli("uninstall", "--project-dir", str(machine.project)))
    after = json.loads(machine.settings.read_text(encoding="utf-8"))
    assert after["permissions"] == {"allow": ["Bash(ls:*)", "Read"]}


def test_an_older_record_without_original_still_uninstalls(machine: Machine) -> None:
    _put(machine, LAYOUTS["pretty"])
    _ok(machine.init())
    manifest_path = machine.home / "installs.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    del manifest["installs"][0]["original"]
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    out = _ok(machine.cli("uninstall", "--project-dir", str(machine.project)))
    assert "back to the bytes" not in out
    after = json.loads(machine.settings.read_text(encoding="utf-8"))
    assert after == json.loads(PRETTY)


def test_a_file_init_created_is_still_removed(machine: Machine) -> None:
    _ok(machine.init())
    assert "original" not in _record(machine)
    _ok(machine.cli("uninstall", "--project-dir", str(machine.project)))
    assert not machine.settings.exists()


def test_no_original_is_recorded_for_a_file_that_already_held_boundkeep_entries(
    machine: Machine,
) -> None:
    _put(machine, LAYOUTS["pretty"])
    _ok(machine.init())
    (machine.home / "installs.json").unlink()  # the record is lost; the entries stay
    _ok(machine.init("--hook-style", "launcher"))
    assert "original" not in _record(machine)


@pytest.mark.parametrize(
    ("original", "why"),
    [
        ("x", "must be an object"),
        ({"backup": "../x.bak", "sha256": "0" * 64}, "bare name"),
        ({"backup": "a/b.bak", "sha256": "0" * 64}, "bare name"),
        ({"backup": "C:x.bak", "sha256": "0" * 64}, "bare name"),
        ({"backup": "x.json", "sha256": "0" * 64}, "bare name"),
        ({"backup": "x.bak", "sha256": "0" * 63}, "64 lower-case hex"),
        ({"backup": "x.bak", "sha256": "A" * 64}, "64 lower-case hex"),
        ({"backup": "x.bak"}, "64 lower-case hex"),
    ],
)
def test_a_malformed_original_makes_the_manifest_invalid(
    tmp_path: Path, original: object, why: str
) -> None:
    item = {
        "settings_path": str(tmp_path / "settings.json"),
        "scope": "project",
        "created_file": False,
        "hook_command": "python",
        "hook_args": [],
        "post_matcher": "*",
        "installed_at": "2026-12-08T00:00:00Z",
        "original": original,
    }
    path = tmp_path / "installs.json"
    path.write_text(json.dumps({"version": 1, "installs": [item]}), encoding="utf-8")
    with pytest.raises(SettingsError, match=why):
        install.load_manifest(str(path))


def test_the_original_round_trips_through_the_manifest(tmp_path: Path) -> None:
    record = install.InstallRecord(
        settings_path=str(tmp_path / "settings.json"),
        scope="project",
        created_file=False,
        hook_command="python",
        hook_args=(),
        post_matcher="*",
        installed_at="2026-12-08T00:00:00Z",
        original=install.OriginalFile(backup="settings-1-20261208T000000Z.bak", sha256="a" * 64),
    )
    path = tmp_path / "installs.json"
    install.save_manifest(str(path), [record])
    assert install.load_manifest(str(path)) == [record]
