"""``boundkeep web``'s own refusals (M5, spec §11): no web extra, a bad port, a bad address."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from boundkeep import cli


@pytest.fixture(autouse=True)
def _no_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """A refusal that is not one would start a server that never ends: fail at once instead."""
    uvicorn = pytest.importorskip("uvicorn")

    def started(*_a: object, **_k: object) -> None:
        raise AssertionError("boundkeep web started a server where it should have refused")

    monkeypatch.setattr(uvicorn.Server, "run", started)


def test_without_the_web_extra_it_says_how_to_install(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], boundkeep_home: Path
) -> None:
    monkeypatch.setitem(sys.modules, "uvicorn", None)  # import uvicorn raises ImportError
    assert cli.main(["web"]) == 2
    err = capsys.readouterr().err
    assert "boundkeep[web]" in err
    assert "uv sync --extra web" in err


@pytest.mark.parametrize("port", ["-1", "65536"])
def test_a_port_out_of_range_is_refused(
    port: str, capsys: pytest.CaptureFixture[str], boundkeep_home: Path
) -> None:
    assert cli.main(["web", "--port", port]) == 2
    assert "--port" in capsys.readouterr().err


@pytest.mark.parametrize("address", ["example.com", "localhost", "", "127.0.0.1:80"])
def test_unsafe_bind_takes_an_ip_address_only(
    address: str, capsys: pytest.CaptureFixture[str], boundkeep_home: Path
) -> None:
    assert cli.main(["web", "--unsafe-bind", address]) == 2
    assert "IP address" in capsys.readouterr().err


def test_a_port_in_use_is_reported(
    capsys: pytest.CaptureFixture[str], boundkeep_home: Path
) -> None:
    import socket

    taken = socket.socket()
    taken.bind(("127.0.0.1", 0))
    taken.listen(1)
    try:
        assert cli.main(["web", "--port", str(taken.getsockname()[1])]) == 2
        assert "cannot listen" in capsys.readouterr().err
    finally:
        taken.close()
