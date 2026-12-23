"""The small parts of the content scan (M8): which files are documents, what of a ``Read`` is
scanned, the sentence in the question, the child's own functions, the policy key."""

from __future__ import annotations

import importlib.util
import json
import sys
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from boundkeep import hook_main, protocol
from boundkeep.docnames import is_document
from boundkeep.policy import PolicyError
from boundkeep.policy.loader import default_policy_text, parse_policy_text, post_matcher_for
from boundkeep.scan import client
from boundkeep.scan import document as documents
from boundkeep.scan.document import lines_of, of_event, told
from boundkeep.scan.hint import (
    MAX_HINT_CHARS,
    MAX_SESSIONS,
    MAX_TOLD,
    MAX_WAITING,
    Find,
    Hints,
    sentence,
    shortened_path,
    shown_path,
)

# -- which files -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "E:\\p\\docs\\setup.md", "/home/u/p/README", "readme", "E:\\p\\ReadMe", "a.MD", "x.rst",
        "requirements.txt", "E:/p/.md", "C:\\a.py\\README", "/p/node_modules/x/README.md",
    ],
)  # fmt: skip
def test_documents(path: str) -> None:
    assert is_document(path)


@pytest.mark.parametrize(
    "path",
    [
        "a.py", "README.py", "readme-first", "a.md.", "a.md ", "a.md:x", "a.mdx", "a.markdown",
        "E:\\docs.md\\a.py", "/README/", "", "a.txt/", "README.", None, 3, ["a.md"], b"a.md",
    ],
)  # fmt: skip
def test_other_files(path: object) -> None:
    assert not is_document(path)


# -- what of a Read --------------------------------------------------------------------------


def read(content: Any = "one\ntwo\n", path: Any = "E:\\p\\a.md", **file: Any) -> dict[str, Any]:
    whole = {"filePath": path, "content": content, "numLines": 2, "startLine": 1, "totalLines": 2}
    return {
        "hook_event_name": "PostToolUse",
        "session_id": "s1",
        "tool_use_id": "toolu_1",
        "tool_name": "Read",
        "tool_input": {"file_path": path},
        "tool_response": {"type": "text", "file": whole | file},
    }


def test_the_text_of_a_document() -> None:
    found = of_event(read(startLine=5, numLines=2, totalLines=9), "shown")
    assert found is not None
    assert (found.text, found.start_line, found.partial, found.problem) == (
        "one\ntwo\n",
        5,
        True,
        "",
    )
    assert (found.session, found.tool_use_id, found.shown) == ("s1", "toolu_1", "shown")
    assert "one" not in repr(found)  # so that no error text can carry it


@pytest.mark.parametrize(
    ("file", "partial"),
    [
        ({}, False),
        ({"startLine": 2}, True),
        ({"numLines": 1}, True),
        ({"numLines": 1, "totalLines": 1, "truncatedByTokenCap": True}, False),
        ({"totalLines": None}, False),
        ({"startLine": "2", "numLines": 1.0}, False),
    ],
)
def test_a_part_of_a_file(file: dict[str, Any], partial: bool) -> None:
    found = of_event(read(**file), "")
    assert found is not None
    assert found.partial is partial


@pytest.mark.parametrize("name", ["Read_part", "Read_token_cap", "Read_in_subagent"])
def test_recorded_events(load_fixture: Callable[[str], dict[str, Any]], name: str) -> None:
    event = load_fixture(f"PostToolUse__{name}")
    found = of_event(event, "")
    assert found is not None
    assert not found.problem
    assert found.text == event["tool_response"]["file"]["content"]
    assert found.start_line == event["tool_response"]["file"]["startLine"]
    assert found.partial is (name != "Read_in_subagent")


def test_none_of_the_scanners_business() -> None:
    assert of_event(read(path="E:\\p\\a.py"), "") is None
    assert of_event(read() | {"tool_name": "Grep"}, "") is None
    assert of_event(read() | {"tool_input": None}, "") is None
    assert of_event(read(path=7), "") is None


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"tool_response": None}, "no-text"),
        ({"tool_response": "text"}, "no-text"),
        ({"tool_response": {"type": "text"}}, "no-text"),
        ({"tool_response": {"type": "text", "file": {"content": ["a"]}}}, "no-text"),
        ({"tool_response": {"type": "image", "file": {"content": "aGk=", "type": "image/png"}}},
         "no-text"),
        ({"tool_response": {"_elided_chars": 300000}}, "elided"),
    ],
)  # fmt: skip
def test_answers_without_a_text(change: dict[str, Any], problem: str) -> None:
    found = of_event(read() | change, "")
    assert found is not None
    assert (found.problem, found.text) == (problem, "")


def test_no_answer_at_all() -> None:
    event = read()
    del event["tool_response"]
    found = of_event(event, "")
    assert found is not None
    assert found.problem == "no-text"


def test_blank_and_too_long_texts() -> None:
    for text, problem in (
        (" \n\t", "empty"),
        ("", "empty"),
        ("x" * documents.MAX_CHARS, ""),
        ("x" * (documents.MAX_CHARS + 1), "too-large"),
    ):
        found = of_event(read(text), "")
        assert found is not None
        assert found.problem == problem
        assert problem == "" or not found.text


def test_half_a_character_is_no_way_around_the_scan() -> None:
    found = of_event(read("a\ud800b\n\udfffc"), "")
    assert found is not None
    assert found.text == "a\ufffdb\n\ufffdc"


def test_lines_of_a_chunk() -> None:
    event = read("one\ntwo\n\nfour\nfive\n", startLine=10)
    found = of_event(event, "")
    assert found is not None
    text = found.text
    assert lines_of(found, 0, 3) == (10, 10)
    assert lines_of(found, 0, 4) == (10, 10)  # the newline belongs to the line before
    assert lines_of(found, text.index("two"), text.index("five")) == (11, 13)
    assert lines_of(found, 0, text.index("four")) == (10, 11)  # and so do empty lines
    assert lines_of(found, 3, len(text)) == (11, 14)  # a chunk that begins with a newline
    assert lines_of(found, 0, 0) == (10, 10)
    assert lines_of(found, 8, 9) == (12, 12)
    unknown = of_event(read(startLine=None), "")
    assert unknown is not None
    assert lines_of(unknown, 0, 3) is None


def test_what_a_record_says_in_a_row() -> None:
    found = {"result": "found", "score": 0.974, "lines": [3, 9]}
    assert told(found) == "found 0.97, lines 3-9"
    assert told(found | {"lines": ["3", 9]}) == told(found | {"lines": None}) == "found 0.97"
    assert told({"result": "nothing-found", "score": 0.1, "lines": [1, 2]}) == "nothing-found 0.10"
    assert told({"result": "not-scanned", "reason": "low-memory"}) == "not-scanned (low-memory)"
    assert told({"result": 3}) == ""


# -- the sentence ----------------------------------------------------------------------------

ONE = Find("<project>/docs/setup.md", 0.9789, (12, 30))


def test_the_sentence_the_user_saw_in_the_three_hosts() -> None:
    """docs/hook-behavior.md, 2026-12-22: this is the wording that was looked at."""
    assert sentence([ONE], 0) == (
        "ipiscan: this session read `<project>/docs/setup.md` (lines 12-30, score 0.97), which "
        "may contain instructions aimed at an AI. It can be wrong."
    )


def test_several_finds() -> None:
    finds = [ONE, Find("~/b.md", 0.9999, (4, 4)), Find("C.txt", 0.91)]
    assert sentence(finds, 0) == (
        "ipiscan: this session read files that may contain instructions aimed at an AI: "
        "`~/b.md` (line 4, score 0.99); `<project>/docs/setup.md` (lines 12-30, score 0.97); "
        "`C.txt` (score 0.91). It can be wrong."
    )  # the highest score first
    assert "`C.txt` (score 0.91); and 7 more. It" in sentence([*finds, *finds[:2]], 5)


def test_a_long_sentence_names_two_with_shorter_paths_then_one_then_none() -> None:
    long = [Find("<project>/" + c * 60 + ".md", 0.95, (1000, 2000)) for c in "abc"]
    text = sentence(long, 0)
    assert len(text) <= MAX_HINT_CHARS
    assert text.count("`") == 4  # two, with shorter paths, rather than one (revision 80)
    assert "and 1 more" in text
    wide = [Find(f"{c}.md", 0.95, (10**40, 10**41)) for c in "abc"]
    text = sentence(wide, 0)
    assert text.count("`") == 2
    assert "`a.md`" in text
    assert "and 2 more" in text
    for count in range(1, 9):
        for size in (5, 30, 75, 300, 9000):
            for lines in (None, (1, 2), (10**15, 10**16)):
                finds = [Find("<project>/x/" + "n" * size, 0.91, lines)] * count
                assert len(sentence(finds, 10**6)) <= MAX_HINT_CHARS
    huge = (10**120, 10**121)
    assert sentence([Find("a.md", 0.9, huge)] * 2, 3) == (
        "ipiscan: this session read 5 file(s) that may contain instructions aimed at an AI "
        "('boundkeep log' names them). It can be wrong."
    )


def test_a_shortened_path_keeps_the_name() -> None:
    path = "<project>/" + "folder/" * 20 + "setup.md"
    assert shortened_path(path, 80) == "<project>/.../setup.md"
    assert shortened_path("~/" + "x" * 90 + "/a.md", 80) == "~/.../a.md"
    assert shortened_path("E:/" + "x" * 90 + "/a.md", 80) == ".../a.md"
    assert shortened_path("x" * 90 + ".md", 20) == "..." + "x" * 14 + ".md"
    assert shortened_path("short.md", 80) == "short.md"


@pytest.mark.parametrize(
    ("path", "shown"),
    [
        ("E:\\Proj\\docs\\Setup.md", "<project>/docs/Setup.md"),
        ("e:/proj/a.md", "<project>/a.md"),
        ("E:\\proj2\\a.md", "E:/proj2/a.md"),
        ("C:\\Users\\Me\\x\\a.md", "~/x/a.md"),
        ("E:\\proj", "E:/proj"),
        ("E:\\proj\\a\u202e`b\n.md", "<project>/a??b?.md"),
        ("E:\\proj\\\u0130\\a.md", "<project>/\u0130/a.md"),
    ],
)
def test_paths_as_the_user_sees_them(path: str, shown: str) -> None:
    assert shown_path(path, "E:\\proj\\", "C:\\Users\\me", windows=True) == shown


def test_paths_elsewhere() -> None:
    assert shown_path("/p/A/a.md", "/p/a", "/home/me", windows=False) == "/p/A/a.md"
    assert shown_path("/p/a/x\\y.md", "/p/a", "/home/me", windows=False) == "<project>/x\\y.md"
    assert shown_path("/home/me/a.md", None, "/home/me", windows=False) == "~/a.md"


def test_a_secret_in_a_path_is_not_shown() -> None:
    token = "sk-ant-api03-" + "A1b2C3d4" * 6
    assert token not in shown_path(f"E:\\proj\\{token}\\a.md", "E:\\proj", "", windows=True)


def test_each_find_is_told_once() -> None:
    hints = Hints()
    hints.found("s", "a.md", "digest", ONE)
    assert hints.asked("other") == ""
    assert "setup.md" in hints.asked("s")
    assert hints.asked("s") == ""
    hints.found("s", "a.md", "digest", ONE)  # read again, the same
    assert hints.asked("s") == ""
    hints.found("s", "a.md", "changed", ONE)
    hints.found("s", "b.md", "digest", Find("b.md", 0.95))
    text = hints.asked("s")
    assert "setup.md" in text
    assert "b.md" in text
    assert hints.asks("s") == 4
    assert hints.asks("other") == 1


def test_no_session_no_hint() -> None:
    hints = Hints()
    hints.found("", "a.md", "d", ONE)
    assert [hints.asked(one) for one in ("", None, 3, "s")] == [""] * 4


def test_what_is_kept_is_bounded() -> None:
    hints = Hints()
    for i in range(MAX_TOLD + 10):
        hints.found("s", f"{i}.md", "d", Find(f"{i}.md", 0.95))
    entry = hints._sessions["s"]
    assert (len(entry.waiting), entry.more) == (MAX_WAITING, MAX_TOLD + 10 - MAX_WAITING)
    assert len(entry.told) == MAX_TOLD
    assert f"and {MAX_TOLD + 10 - 3} more" in hints.asked("s")
    for i in range(MAX_SESSIONS):
        hints.asked(f"other{i}")
    assert len(hints._sessions) == MAX_SESSIONS
    assert "s" not in hints._sessions  # the one that was quiet for longest went
    assert f"other{MAX_SESSIONS - 1}" in hints._sessions
    hints.asked("other0")
    hints.asked("one more")
    assert "other0" in hints._sessions
    assert "other1" not in hints._sessions
    hints.found("other2", "a.md", "d", ONE)
    hints.forget_finds()
    assert hints.asked("other2") == ""


# -- the child's own functions ----------------------------------------------------------------


@pytest.fixture
def worker() -> types.ModuleType:
    """The script as a module: it must not be importable by accident (it is run by its path)."""
    spec = importlib.util.spec_from_file_location("bk_scan_worker", client.WORKER)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeError(Exception):
    pass


class Timeout(FakeError):
    pass


class Input(FakeError):
    pass


@pytest.fixture
def ipiscan(monkeypatch: pytest.MonkeyPatch, worker: types.ModuleType, tmp_path: Path) -> Any:
    package, model = types.ModuleType("ipiscan"), types.ModuleType("ipiscan.model")
    errors = types.ModuleType("ipiscan.errors")
    file = types.SimpleNamespace
    vars(package).update(__version__="0.1.0", Scanner=lambda **given: file(**given))
    vars(errors).update(ScanTimeout=Timeout, InputError=Input)
    calls: list[Any] = []

    def load(variant: str, model_dir: object, threads: int, fetch: Any) -> object:
        calls.append((variant, model_dir, threads, fetch("int8/model.onnx")))
        return "model"

    vars(model).update(
        MODEL_DIR_VARIABLE="IPISCAN_MODEL_DIR",
        VARIANTS={"int8": file(path="int8/model.onnx")},
        TOKENIZER=file(path="tokenizer.json"),
        check_tokenizers_version=lambda: None,
        from_hugging_face=lambda name: tmp_path / "cache" / name,
        load=load,
        calls=calls,
    )
    for name, module in (
        ("ipiscan", package),
        ("ipiscan.model", model),
        ("ipiscan.errors", errors),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(worker, "find_spec", lambda name: object())
    monkeypatch.delenv("IPISCAN_MODEL_DIR", raising=False)
    for folder in ("cache", "named"):
        (tmp_path / folder / "int8").mkdir(parents=True)
        for name in ("int8/model.onnx", "tokenizer.json"):
            (tmp_path / folder / name).write_text(folder)
    return file(package=package, model=model, root=tmp_path)


CONFIG = {"variant": "int8", "model_dir": None, "threads": 4, "timeout_s": 60}


def test_the_child_knows_the_codes_the_daemon_accepts(worker: types.ModuleType) -> None:
    assert set(worker.ERRORS) == client._CHILD_ERRORS


@pytest.mark.parametrize(
    ("version", "fits"),
    [("0.1.0", True), ("0.1.12", True), ("0.2.0", False), ("0.0.9", False), ("1.0.0", False),
     ("0.1.1rc1", False), ("0.1", False), ("", False)],
)  # fmt: skip
def test_versions(worker: types.ModuleType, ipiscan: Any, version: str, fits: bool) -> None:
    ipiscan.package.__version__ = version
    if fits:
        assert worker.import_model()[1] == [int(part) for part in version.split(".")]
        return
    with pytest.raises(worker.Failed, match="wrong-version"):
        worker.import_model()


@pytest.mark.parametrize("missing", ["ipiscan", "onnxruntime"])
def test_not_installed(
    worker: types.ModuleType, ipiscan: Any, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    monkeypatch.setattr(worker, "find_spec", lambda name: None if name == missing else object())
    with pytest.raises(worker.Failed, match="not-installed"):
        worker.import_model()


def test_the_extra_and_the_child_want_the_same_versions(repo_root: Path) -> None:
    import tomllib

    extras = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    assert extras["project"]["optional-dependencies"]["scan"] == ["ipiscan>=0.1.0,<0.2"]


def test_where_the_files_are(
    worker: types.ModuleType, ipiscan: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def folder(config: dict[str, Any]) -> str:
        return Path(worker.look(ipiscan.model, config)["int8/model.onnx"]).read_text("utf-8")

    named = str(ipiscan.root / "named")
    assert folder(CONFIG) == "cache"
    assert folder(CONFIG | {"model_dir": named}) == "named"
    monkeypatch.setenv("IPISCAN_MODEL_DIR", named)
    assert folder(CONFIG) == "named"
    # a folder that was named is not left for the cache
    (ipiscan.root / "named" / "tokenizer.json").unlink()
    with pytest.raises(worker.Failed, match="model-missing"):
        worker.look(ipiscan.model, CONFIG)


def test_the_files_are_not_there(worker: types.ModuleType, ipiscan: Any) -> None:
    def offline(name: str) -> str:
        raise FakeError(f"could not fetch {name}")

    ipiscan.model.from_hugging_face = offline
    with pytest.raises(worker.Failed, match="model-missing"):
        worker.look(ipiscan.model, CONFIG)


def test_loading_uses_the_files_that_were_found_and_can_fetch_none(
    worker: types.ModuleType, ipiscan: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("IPISCAN_MODEL_DIR", "somewhere else")
    scanner = worker.load(ipiscan.model, CONFIG, {"int8/model.onnx": "found.onnx"})
    assert ipiscan.model.calls == [("int8", None, 4, Path("found.onnx"))]
    assert (scanner.model, scanner.timeout) == ("model", 60)
    assert "IPISCAN_MODEL_DIR" not in worker.os.environ
    with pytest.raises(worker.Failed, match="model-error"):
        worker.load(ipiscan.model, CONFIG, {})


def _raised(error: BaseException, cause: BaseException | None = None) -> BaseException:
    try:
        raise error from cause
    except BaseException as caught:
        return caught


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (Timeout("stopped"), "timeout"),
        (Input("not text"), "input"),
        (FakeError("the model failed: the text says so"), "model-error"),
        (_raised(FakeError("the model failed"), MemoryError()), "out-of-memory"),
        (FakeError("ONNX Runtime cannot load x: bad allocation"), "out-of-memory"),
        (FakeError("std::bad_alloc"), "out-of-memory"),
    ],
)
def test_only_the_kind_of_an_error_is_told(
    worker: types.ModuleType, ipiscan: Any, error: Exception, code: str
) -> None:
    def scan(text: str) -> Any:
        raise error

    with pytest.raises(worker.Failed) as failed:
        worker.scan(types.SimpleNamespace(scan=scan), "text")
    assert str(failed.value) == code
    assert failed.value.__cause__ is None
    assert failed.value.__suppress_context__


def test_the_child_answers_with_the_highest_chunk(worker: types.ModuleType, ipiscan: Any) -> None:
    worst = types.SimpleNamespace(score=0.9, char_start=3, char_end=8)
    result = types.SimpleNamespace(worst=worst, chunks=(1, 2, 3))
    scanner = types.SimpleNamespace(scan=lambda text: result)
    assert worker.scan(scanner, "text") == {"score": 0.9, "start": 3, "end": 8, "chunks": 3}


def test_the_child_imports_nothing_of_boundkeep(worker: types.ModuleType) -> None:
    source = Path(client.WORKER).read_text(encoding="utf-8")
    imported = [line for line in source.splitlines() if line.startswith(("import ", "from "))]
    assert imported
    assert not any("boundkeep" in line for line in imported)


# -- the policy ------------------------------------------------------------------------------


def policy(block: str = "content_scan: {enabled: true}", **replace: str) -> Any:
    text = default_policy_text() + "\n" + block + "\n"
    for old, new in replace.items():
        text = text.replace(old, new)
    return parse_policy_text(text)


def test_off_by_default() -> None:
    scan = parse_policy_text(default_policy_text()).content_scan
    assert (scan.enabled, scan.threshold, scan.variant, scan.model_dir) == (
        False,
        0.9,
        "fp32",
        None,
    )


@pytest.mark.parametrize(
    "fields",
    [
        "threshold: 0.49", "threshold: 1.0", "threshold: 0.991", "threshold: .nan",
        "threshold: high", "threshold: true", "variant: q4", "variant: null", "enabled: 1",
        "enabled: 'yes'", "model_dir: models", "model_dir: ''", "model_dir: C:models",
        "model_dir: ~/models", "model_dir: \"/a\\nb\"", "timeout: 3", "idle_minutes: 1",
    ],
)  # fmt: skip
def test_values_that_are_refused(fields: str) -> None:
    with pytest.raises(PolicyError):
        policy(f"content_scan:\n  {fields}")


@pytest.mark.parametrize("folder", ["C:\\models", "/srv/models", "E:/m"])
def test_an_absolute_folder(folder: str) -> None:
    assert policy(f"content_scan: {{model_dir: '{folder}'}}").content_scan.model_dir == folder


def test_the_matcher_has_read_only_when_it_is_on() -> None:
    off, scan = parse_policy_text(default_policy_text()), policy()
    assert "Read|" not in post_matcher_for(off)
    assert not post_matcher_for(off).endswith("Read")
    wanted = post_matcher_for(off).removeprefix("^(?:").removesuffix(")$")
    assert post_matcher_for(scan) == f"^(?:{wanted}|Read)$"
    assert post_matcher_for(scan, web_approval=True) == "*"


def test_the_matcher_with_other_sources() -> None:
    def with_sources(*names: str) -> Any:
        base = policy()
        return base.model_copy(update={"taint": base.taint.model_copy(update={"sources": names})})

    assert post_matcher_for(with_sources()) == "Read"
    assert post_matcher_for(with_sources("Read", "WebFetch")) == "Read|WebFetch"
    many = tuple(f"T{i}" for i in range(64))
    assert post_matcher_for(with_sources(*many)).split("|") == [*many, "Read"]
    with pytest.raises(PolicyError):
        post_matcher_for(with_sources("bad name("))


# -- the hook client --------------------------------------------------------------------------

MARK = "BKCANARY-7f3a"


@pytest.mark.parametrize(
    ("event", "goes"),
    [
        (read(MARK), True),
        (read(MARK, "E:\\p\\README"), True),
        (read(MARK, "E:\\p\\a.py"), False),
        (read(MARK, None), False),
        (read(MARK) | {"tool_input": MARK[:3]}, False),
        (read(MARK, "E:\\p\\a.py") | {"tool_name": "Grep"}, True),  # as before: not ours to change
    ],
)
def test_the_text_of_other_files_stays_in_the_hook(event: dict[str, Any], goes: bool) -> None:
    before = json.dumps(event)
    line = hook_main._encode(protocol.EVENT_POST, event, 1000, "a" * 32)
    assert (MARK.encode() in line) is goes
    assert json.dumps(event) == before
    sent = json.loads(line)["payload"]
    assert sent["tool_name"] == event["tool_name"]
    assert sent["tool_input"] == event["tool_input"]


def test_only_a_post_event_is_looked_at() -> None:
    line = hook_main._encode(protocol.EVENT_PRE, read(MARK, "E:\\p\\a.py"), 1000, "a" * 32)
    assert MARK.encode() in line
