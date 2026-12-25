"""The child process of the content scan (spec §11 "内容扫描", revision 78).

Run by file path with ``python -I``: it imports the standard library and ipiscan, nothing of
boundkeep. Texts come in on its standard input and numbers go out on its standard output, one JSON
object per line. It never says anything about a text but its score and where the highest one is,
and of an error only a code of ``ERRORS``: the words of an exception may carry pieces of the text.

``worker.py check``  is ipiscan here, in a version that fits, and are the model files? Nothing is
                     loaded.
``worker.py scan``   load the model, then score one text after the other.

The first line it writes is its process id: the ``python.exe`` of a virtual environment only starts
the real interpreter, and the daemon has to put that one under its limits. The first line it reads
is the configuration. It ends as soon as its input does, also in the middle of a text: a daemon that
is gone, however it went, leaves no process that holds a gigabyte.
"""

from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time
from importlib import import_module
from importlib.util import find_spec
from pathlib import Path
from typing import Any

ERRORS = (
    "not-installed",
    "wrong-version",
    "model-missing",
    "model-error",
    "out-of-memory",
    "timeout",
    "input",
)
VERSION_FROM, VERSION_BELOW = (0, 1, 0), (0, 2, 0)  # as in the extra ``scan`` of pyproject.toml
MAX_LINE = 8 * 1024 * 1024


class Failed(Exception):
    """``code``: one of ``ERRORS``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def out_of_memory(error: BaseException | None) -> bool:
    """ONNX Runtime says "bad allocation" (Windows) or "std::bad_alloc" in words of its own, and
    ipiscan puts them into a ModelError; numpy raises a MemoryError, which is then its cause."""
    seen = 0
    while error is not None and seen < 10:
        text = str(error)
        if isinstance(error, MemoryError) or "bad allocation" in text or "bad_alloc" in text:
            return True
        error, seen = error.__cause__ or error.__context__, seen + 1
    return False


def import_model() -> tuple[Any, list[int]]:
    """``ipiscan.model`` and its version, or why not."""
    try:
        if find_spec("ipiscan") is None or find_spec("onnxruntime") is None:
            raise Failed("not-installed")
        ipiscan, model = import_module("ipiscan"), import_module("ipiscan.model")
    except Failed:
        raise
    except Exception as error:  # noqa: BLE001 - a broken installation raises anything
        raise Failed("out-of-memory" if out_of_memory(error) else "not-installed") from None
    try:
        version = tuple(int(part) for part in ipiscan.__version__.split("."))
    except ValueError:  # 0.1.1rc1 and the like: nobody asked for those
        version = ()
    if len(version) != 3 or not VERSION_FROM <= version < VERSION_BELOW:
        raise Failed("wrong-version")
    return model, list(version)


def look(model: Any, config: dict[str, Any]) -> dict[str, str]:
    """Where the files are. A folder that somebody named is not left for the cache."""
    try:
        model.check_tokenizers_version()
    except Exception:  # noqa: BLE001
        raise Failed("wrong-version") from None
    folder = config["model_dir"] or os.environ.get(model.MODEL_DIR_VARIABLE)
    files = {}
    for one in (model.VARIANTS[config["variant"]], model.TOKENIZER):
        if folder:
            path = os.path.join(folder, *one.path.split("/"))
        else:
            try:
                path = str(model.from_hugging_face(one.path))  # offline: HF_HUB_OFFLINE
            except Exception:  # noqa: BLE001 - not there; its words are of no use here
                raise Failed("model-missing") from None
        if not os.path.isfile(path):
            raise Failed("model-missing")
        files[one.path] = path
    return files


def load(model: Any, config: dict[str, Any], files: dict[str, str]) -> Any:
    """A scanner that has passed ipiscan's own checks: the hashes, and the recorded scores. It is
    told where the files are, so nothing here could fetch one even if the hub were asked."""
    os.environ.pop(model.MODEL_DIR_VARIABLE, None)  # ``files`` are from there already
    try:
        loaded = model.load(
            config["variant"], None, config["threads"], fetch=lambda name: Path(files[name])
        )
        return import_module("ipiscan").Scanner(model=loaded, timeout=config["timeout_s"])
    except Exception as error:  # noqa: BLE001 - onnxruntime raises kinds of its own
        raise Failed("out-of-memory" if out_of_memory(error) else "model-error") from None


def scan(scanner: Any, text: str) -> dict[str, float | int]:
    errors = import_module("ipiscan.errors")
    try:
        worst = (result := scanner.scan(text)).worst
    except errors.ScanTimeout:
        raise Failed("timeout") from None
    except errors.InputError:
        raise Failed("input") from None
    except Exception as error:  # noqa: BLE001 - only the kind is told, never the words
        raise Failed("out-of-memory" if out_of_memory(error) else "model-error") from None
    return {
        "score": float(worst.score),
        "start": int(worst.char_start),
        "end": int(worst.char_end),
        "chunks": len(result.chunks),
    }


def main(mode: str) -> None:
    # Whatever a library prints must not end up between the answers, and none may look at the real
    # standard input: a DLL that is being loaded asks Windows what kind of file it is, and that
    # question waits for as long as another thread is reading from it (loading never ended).
    source, out = os.fdopen(os.dup(0), "rb"), os.dup(1)
    nothing = os.open(os.devnull, os.O_RDWR)
    for standard in (0, 1, 2):
        os.dup2(nothing, standard)
    lines: queue.SimpleQueue[bytes] = queue.SimpleQueue()

    def say(**fields: Any) -> None:
        os.write(out, (json.dumps(fields) + "\n").encode("ascii"))

    def read() -> None:
        while True:
            line = source.readline(MAX_LINE + 1)
            if not line.endswith(b"\n"):  # the end, or no line of ours
                os._exit(0)
            lines.put(line)

    say(pid=os.getpid())
    threading.Thread(target=read, daemon=True).start()
    began = time.monotonic()
    config = json.loads(lines.get())

    def took() -> int:
        return int((time.monotonic() - began) * 1000)

    try:
        model, version = import_model()
        files = look(model, config)
        scanner = load(model, config, files) if mode == "scan" else None
    except Failed as failed:
        say(n=0, error=failed.code)
        return
    say(n=0, version=version, ms=took())
    while scanner is not None:
        request = json.loads(lines.get())
        began = time.monotonic()
        try:
            answer = scan(scanner, request["text"])
        except Failed as failed:
            say(n=request["n"], error=failed.code)
        else:
            say(n=request["n"], ms=took(), **answer)
        del request


if __name__ == "__main__":
    main(sys.argv[1])
    os._exit(0)
