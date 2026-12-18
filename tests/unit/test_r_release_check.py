"""Release step R: scripts/release_check.py, what .github/workflows/release.yml runs before it
publishes anything.

* the version is ``__version__`` and the tag must be ``v`` plus exactly it;
* the changelog must have the version's section, dated for a release (``unreleased`` passes a dry
  run only), and its text is the release's description;
* the sdist and the wheel must carry what they should and nothing from ``eval/``, ``tests/``,
  ``docs/``: the evaluation data and the records of LLM runs stay in the repository.
"""

from __future__ import annotations

import importlib.util
import io
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

import boundkeep

ROOT = Path(__file__).resolve().parents[2]
V = "1.2.3"


def _load() -> Any:
    spec = importlib.util.spec_from_file_location(
        "release_check", ROOT / "scripts" / "release_check.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rc = _load()


# ------------------------------------------------------------------ the version and the tag


def test_the_version_is_the_packages() -> None:
    assert rc.read_version() == boundkeep.__version__


@pytest.mark.parametrize(
    "text",
    [
        "",  # none
        '__version__ = "1.0.0"\n__version__ = "1.0.1"\n',  # two
        '__version__ = "1.0"\n',  # not a version this project uses
        '__version__ = "1.0.0; rm -rf"\n',
        '    __version__ = "1.0.0"\n',  # not at the start of a line
    ],
)
def test_a_version_line_that_is_missing_doubled_or_odd_is_refused(
    text: str, tmp_path: Path
) -> None:
    (tmp_path / "src" / "boundkeep").mkdir(parents=True)
    (tmp_path / "src" / "boundkeep" / "__init__.py").write_text(text, encoding="utf-8")
    with pytest.raises(rc.ReleaseError):
        rc.read_version(tmp_path)


@pytest.mark.parametrize(
    ("version", "pre"),
    [
        ("0.1.0", False),
        ("1.10.3", False),
        ("0.1.0.post1", False),
        ("0.1.0rc1", True),
        ("0.2.0a3", True),
        ("0.2.0b1", True),
        ("0.2.0.dev4", True),
    ],
)
def test_a_pre_release_is_told_from_a_release(version: str, pre: bool) -> None:
    assert rc._VERSION.fullmatch(version)
    assert rc.is_prerelease(version) is pre


def test_the_tag_must_be_v_plus_the_version() -> None:
    rc.check_tag("v0.1.0", "0.1.0")
    for tag in ("0.1.0", "v0.1", "v0.1.0rc1", "V0.1.0", "v0.1.0 ", "release-0.1.0", "m5-done"):
        with pytest.raises(rc.ReleaseError):
            rc.check_tag(tag, "0.1.0")


# ------------------------------------------------------------------ the changelog

CHANGELOG = """# Changelog

Intro.

## [1.3.0] - unreleased

Next.

## [1.2.3] - 2027-01-05

The text of 1.2.3.

### Added

- one thing

## [1.2.2] - 2026-12-20

Older.
"""


def test_the_section_of_the_version_is_the_releases_description() -> None:
    date, body = rc.changelog_section(CHANGELOG, V, dated=True)
    assert date == "2027-01-05"
    assert body == "The text of 1.2.3.\n\n### Added\n\n- one thing\n"


def test_the_last_section_runs_to_the_end() -> None:
    assert rc.changelog_section(CHANGELOG, "1.2.2", dated=True) == ("2026-12-20", "Older.\n")


def test_an_unreleased_section_passes_a_dry_run_only() -> None:
    assert rc.changelog_section(CHANGELOG, "1.3.0", dated=False) == ("unreleased", "Next.\n")
    with pytest.raises(rc.ReleaseError, match="needs its date"):
        rc.changelog_section(CHANGELOG, "1.3.0", dated=True)


@pytest.mark.parametrize("word", ["soon", "2027-1-5", "2027/01/05", "TBD", "Unreleased"])
def test_any_other_word_for_the_date_is_refused_even_in_a_dry_run(word: str) -> None:
    text = f"## [{V}] - {word}\n\nText.\n"
    for dated in (True, False):
        with pytest.raises(rc.ReleaseError):
            rc.changelog_section(text, V, dated=dated)


def test_a_missing_doubled_or_empty_section_is_refused() -> None:
    with pytest.raises(rc.ReleaseError, match="0 sections"):
        rc.changelog_section(CHANGELOG, "9.9.9", dated=False)
    with pytest.raises(rc.ReleaseError, match="2 sections"):
        rc.changelog_section(CHANGELOG + f"\n## [{V}] - 2027-01-06\n\nAgain.\n", V, dated=True)
    with pytest.raises(rc.ReleaseError, match="empty"):
        rc.changelog_section(
            f"## [{V}] - 2027-01-05\n\n## [1.0.0] - 2026-01-01\n\nx\n", V, dated=True
        )


def test_the_repositorys_changelog_has_the_current_versions_section() -> None:
    # a version bump without its changelog section fails here, before any tag is pushed
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    _date, body = rc.changelog_section(text, boundkeep.__version__, dated=False)
    assert body.strip()


# ------------------------------------------------------------------ the built files

POLICY = (ROOT / "policies" / "default.yaml").read_bytes()
INIT = f'"""boundkeep."""\n\n__version__ = "{V}"\n'.encode()


def _sdist_files(version: str = V) -> dict[str, bytes]:
    init = INIT.replace(V.encode(), version.encode())
    files = dict.fromkeys(rc.SDIST_REQUIRED, b"x\n")
    files["src/boundkeep/__init__.py"] = init
    files["policies/default.yaml"] = POLICY
    files["PKG-INFO"] = b"Metadata-Version: 2.4\n"
    files[".gitignore"] = b"\n"
    return files


def _wheel_files(version: str = V) -> dict[str, bytes]:
    files = dict.fromkeys(rc.WHEEL_REQUIRED, b"x\n")
    files["boundkeep/__init__.py"] = INIT.replace(V.encode(), version.encode())
    files["boundkeep/data/default.yaml"] = POLICY
    info = f"boundkeep-{V}.dist-info/"
    files[info + "METADATA"] = (
        f"Metadata-Version: 2.4\nName: boundkeep\nVersion: {version}\n".encode()
    )
    files[info + "RECORD"] = b""
    return files


def _write(dist: Path, sdist: dict[str, bytes], wheel: dict[str, bytes]) -> Path:
    dist.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dist / f"boundkeep-{V}.tar.gz", "w:gz") as tar:
        for name, data in sdist.items():
            info = tarfile.TarInfo(f"boundkeep-{V}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with zipfile.ZipFile(dist / f"boundkeep-{V}-py3-none-any.whl", "w") as archive:
        for name, data in wheel.items():
            archive.writestr(name, data)
    return dist


def test_a_dist_with_what_belongs_in_it_passes(tmp_path: Path) -> None:
    dist = _write(tmp_path / "dist", _sdist_files(), _wheel_files())
    assert rc.check_dist(dist, V) == (len(_sdist_files()), len(_wheel_files()))


def test_uvs_gitignore_in_the_output_directory_is_not_a_package(tmp_path: Path) -> None:
    dist = _write(tmp_path / "dist", _sdist_files(), _wheel_files())
    (dist / ".gitignore").write_text("*\n", encoding="utf-8")
    rc.check_dist(dist, V)


@pytest.mark.parametrize(
    "extra", ["boundkeep-1.2.2.tar.gz", "notes.md", "boundkeep-1.2.3-py3-none-win_amd64.whl"]
)
def test_any_other_file_in_the_directory_is_refused(extra: str, tmp_path: Path) -> None:
    dist = _write(tmp_path / "dist", _sdist_files(), _wheel_files())
    (dist / extra).write_bytes(b"")
    with pytest.raises(rc.ReleaseError, match="not exactly"):
        rc.check_dist(dist, V)


def test_a_missing_file_or_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(rc.ReleaseError, match="not exactly"):
        rc.check_dist(tmp_path / "nothing", V)
    dist = _write(tmp_path / "dist", _sdist_files(), _wheel_files())
    (dist / f"boundkeep-{V}.tar.gz").unlink()
    with pytest.raises(rc.ReleaseError, match="not exactly"):
        rc.check_dist(dist, V)


@pytest.mark.parametrize(
    "name",
    [
        "eval/report.md",
        "eval/datasets/holdout/h3/pairs.jsonl",
        "tests/unit/test_x.py",
        "docs/threat-model.md",
        "scripts/demo.py",
        ".github/workflows/ci.yml",
        "CLAUDE.md",
        "uv.lock",
    ],
)
def test_an_sdist_with_anything_else_from_the_repository_is_refused(
    name: str, tmp_path: Path
) -> None:
    files = _sdist_files()
    files[name] = b"x\n"
    dist = _write(tmp_path / "dist", files, _wheel_files())
    with pytest.raises(rc.ReleaseError, match="the sdist carries"):
        rc.check_dist(dist, V)


@pytest.mark.parametrize(
    "name",
    [
        "src/boundkeep/.env",
        "src/boundkeep/.env.production",
        "src/boundkeep/holdout/a.jsonl",
        "src/llm-runs/20261206T092208Z.jsonl",
        "policies/authoring/h3-1.txt",
    ],
)
def test_secrets_sealed_samples_and_run_records_are_refused_wherever_they_sit(
    name: str, tmp_path: Path
) -> None:
    files = _sdist_files()
    files[name] = b"x\n"
    with pytest.raises(rc.ReleaseError, match="must not carry"):
        rc.check_dist(_write(tmp_path / "a", files, _wheel_files()), V)
    wheel = _wheel_files()
    wheel["boundkeep/" + name.split("/", 1)[1]] = b"x\n"
    with pytest.raises(rc.ReleaseError, match="must not carry"):
        rc.check_dist(_write(tmp_path / "b", _sdist_files(), wheel), V)


def test_names_that_only_look_alike_are_not_refused(tmp_path: Path) -> None:
    files = _sdist_files()
    files["src/boundkeep/evalkit/holdout.py"] = b"x\n"  # the module, not the samples
    files["src/boundkeep/environment.py"] = b"x\n"
    rc.check_dist(_write(tmp_path / "dist", files, _wheel_files()), V)


@pytest.mark.parametrize("name", list(_load().SDIST_REQUIRED))
def test_an_sdist_without_a_required_file_is_refused(name: str, tmp_path: Path) -> None:
    files = _sdist_files()
    del files[name]
    with pytest.raises(rc.ReleaseError, match="the sdist lacks"):
        rc.check_dist(_write(tmp_path / "dist", files, _wheel_files()), V)


def test_the_list_for_the_wheel_names_every_file_of_the_page() -> None:
    """Two names of files that were gone stood in it after the page was rewritten (M7)."""
    named = {n.rsplit("/", 1)[1] for n in rc.WHEEL_REQUIRED if "/web/static/" in n}
    folder = ROOT / "src" / "boundkeep" / "web" / "static"
    assert named == {p.name for p in folder.iterdir() if p.is_file()}


@pytest.mark.parametrize("name", list(_load().WHEEL_REQUIRED))
def test_a_wheel_without_a_required_file_is_refused(name: str, tmp_path: Path) -> None:
    files = _wheel_files()
    del files[name]
    with pytest.raises(rc.ReleaseError, match="the wheel lacks"):
        rc.check_dist(_write(tmp_path / "dist", _sdist_files(), files), V)


def test_a_file_outside_the_sdists_directory_is_refused(tmp_path: Path) -> None:
    dist = _write(tmp_path / "dist", _sdist_files(), _wheel_files())
    with tarfile.open(dist / f"boundkeep-{V}.tar.gz", "w:gz") as tar:
        for name, data in {**_sdist_files(), "../evil.py": b"x\n"}.items():
            full = name if name.startswith("..") else f"boundkeep-{V}/{name}"
            info = tarfile.TarInfo(full)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with pytest.raises(rc.ReleaseError, match="outside"):
        rc.check_dist(dist, V)


def test_another_top_level_in_the_wheel_is_refused(tmp_path: Path) -> None:
    files = _wheel_files()
    files["tests/test_x.py"] = b"x\n"
    with pytest.raises(rc.ReleaseError, match="top level"):
        rc.check_dist(_write(tmp_path / "dist", _sdist_files(), files), V)


def test_a_version_that_differs_inside_the_files_is_refused(tmp_path: Path) -> None:
    with pytest.raises(rc.ReleaseError, match="sdist's __version__"):
        rc.check_dist(_write(tmp_path / "a", _sdist_files("1.2.4"), _wheel_files()), V)
    wheel = _wheel_files()
    wheel["boundkeep/__init__.py"] = INIT.replace(V.encode(), b"1.2.4")
    with pytest.raises(rc.ReleaseError, match="wheel's __version__"):
        rc.check_dist(_write(tmp_path / "b", _sdist_files(), wheel), V)
    wheel = _wheel_files()
    wheel[f"boundkeep-{V}.dist-info/METADATA"] = b"Name: boundkeep\nVersion: 1.2.4\n"
    with pytest.raises(rc.ReleaseError, match="metadata"):
        rc.check_dist(_write(tmp_path / "c", _sdist_files(), wheel), V)


def test_a_wheel_whose_default_policy_is_not_the_repositorys_is_refused(tmp_path: Path) -> None:
    wheel = _wheel_files()
    wheel["boundkeep/data/default.yaml"] = POLICY + b"\n# changed\n"
    with pytest.raises(rc.ReleaseError, match="default policy"):
        rc.check_dist(_write(tmp_path / "dist", _sdist_files(), wheel), V)


# ------------------------------------------------------------------ the command


def test_a_dry_run_writes_the_notes_and_the_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    notes = tmp_path / "notes.md"
    assert rc.main(["--notes", str(notes)]) == 0
    version = boundkeep.__version__
    assert f"version {version}" in capsys.readouterr().out
    assert notes.read_text(encoding="utf-8").strip()
    assert "## [" not in notes.read_text(encoding="utf-8")  # the section's text, no heading
    assert out.read_text(encoding="utf-8") == (
        f"version={version}\nprerelease={'true' if rc.is_prerelease(version) else 'false'}\n"
    )


def test_a_wrong_tag_fails_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    notes = tmp_path / "notes.md"
    assert rc.main(["--notes", str(notes), "--tag", "v0.0.0"]) == 1
    assert "release check failed" in capsys.readouterr().err
    assert not notes.exists()
    assert not out.exists()


def test_a_dist_that_is_not_there_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    assert rc.main(["--dist", str(tmp_path / "missing")]) == 1


# ------------------------------------------------------------------ the workflow

WORKFLOW = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8"))


def _steps(job: str) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = WORKFLOW["jobs"][job]["steps"]
    return steps


def test_only_a_version_tag_publishes() -> None:
    triggers = WORKFLOW[True]  # YAML reads the key `on` as true
    assert triggers == {"push": {"tags": ["v[0-9]*"]}, "workflow_dispatch": None}
    for job in ("publish-pypi", "github-release"):
        assert WORKFLOW["jobs"][job]["if"] == "github.event_name == 'push'"
    assert WORKFLOW["jobs"]["publish-pypi"]["needs"] == ["build", "install-check"]
    assert WORKFLOW["jobs"]["github-release"]["needs"] == ["build", "publish-pypi"]


def test_the_workflow_holds_no_secret_and_the_least_permissions() -> None:
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8")
    assert "secrets." not in text  # Trusted Publishing: no token
    assert WORKFLOW["permissions"] == {"contents": "read"}
    jobs = WORKFLOW["jobs"]
    assert jobs["build"]["permissions"] == {"contents": "read", "actions": "read"}
    assert "permissions" not in jobs["install-check"]
    assert jobs["publish-pypi"]["permissions"] == {"id-token": "write"}
    assert jobs["publish-pypi"]["environment"]["name"] == "pypi"
    assert jobs["github-release"]["permissions"] == {"contents": "write"}


def test_every_action_is_pinned_to_a_commit() -> None:
    used = [s["uses"] for job in WORKFLOW["jobs"] for s in _steps(job) if "uses" in s]
    assert len(used) >= 10
    for ref in used:
        name, _, commit = ref.partition("@")
        assert name.count("/") == 1, ref
        assert len(commit) == 40, ref
        assert set(commit) <= set("0123456789abcdef"), ref


def test_no_step_puts_an_expression_into_a_script() -> None:
    # values reach the scripts through env, never by ${{ }} inside `run` (script injection)
    for job in WORKFLOW["jobs"]:
        for step in _steps(job):
            assert "${{" not in step.get("run", ""), (job, step.get("name"))


def test_the_check_runs_before_anything_is_uploaded() -> None:
    names = [s.get("name") or s.get("uses", "").split("@")[0] for s in _steps("build")]
    assert names.index("Version, changelog and contents") < names.index("actions/upload-artifact")
    assert names.index("The tagged commit is on main and its CI run passed") < names.index(
        "Build the sdist and the wheel"
    )
    gate = _steps("build")[names.index("The tagged commit is on main and its CI run passed")]
    assert gate["if"] == "github.event_name == 'push'"
