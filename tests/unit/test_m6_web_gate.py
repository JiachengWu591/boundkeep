"""``boundkeep web --control`` over HTTP, in process: the checks of a write in their order, the
three credentials, the lock, and that nothing of it exists without ``--control`` (spec revision
70, §11; threat model C1 to C10)."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")
from starlette.testclient import TestClient

from boundkeep import paths
from boundkeep.web.app import create_app
from boundkeep.web.logindex import LogIndex
from boundkeep.web.security import MAX_BODY, NO_WRITE_TOKEN, WRITE_PATHS, Gate, Guard
from tests.helpers.console import Rig, as_json

PORT = 50123
ORIGIN = f"http://127.0.0.1:{PORT}"


class Page:
    """A browser page that logged in: the cookie and the page token, and maybe the write token."""

    def __init__(self, rig: Rig) -> None:
        self.rig = rig
        self.client = TestClient(rig.app(), base_url=ORIGIN, follow_redirects=False)
        answer = self.client.get(f"/login?token={rig.gate.token}")
        assert answer.status_code == 303
        place, _, self.token = answer.headers["location"].partition("#")
        assert place == "/"
        assert self.token == rig.control.page_token
        self.write = ""

    def headers(self, **more: str | None) -> dict[str, str]:
        out: dict[str, str | None] = {
            "origin": ORIGIN,
            "sec-fetch-site": "same-origin",
            "content-type": "application/json",
            "x-boundkeep-page": self.token,
            "x-boundkeep-write": self.write or None,
            **{k.replace("_", "-"): v for k, v in more.items()},
        }
        return {k: v for k, v in out.items() if v is not None}

    def post(self, path: str, body: Any = None, **headers: str | None) -> Any:
        data = json.dumps({} if body is None else body)
        return self.client.post(path, content=data, headers=self.headers(**headers))

    def get(self, path: str, **headers: str | None) -> Any:
        return self.client.get(path, headers=self.headers(content_type=None, **headers))

    def unlock(self) -> Page:
        self.write = self.rig.unlock()
        return self

    def question(self, command: str = "npm test") -> tuple[Any, str]:
        assert as_json(self.get("/api/control/state"))["ok"]
        hook = self.rig.ask({"command": command})
        assert hook.first == "ask"
        (entry,) = as_json(self.get("/api/control/state"))["items"]
        return hook, entry["ref"]


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    made = Rig(tmp_path / "home", monkeypatch)
    made.start()
    return made


@pytest.fixture
def page(rig: Rig) -> Page:
    return Page(rig)


# --------------------------------------------------------------------------- read-only stays so


def test_without_control_nothing_of_it_exists(rig: Rig) -> None:
    gate = Gate()
    app = create_app(LogIndex(paths.audit_log_file(str(rig.home))), port=PORT, gate=gate)
    client = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    answer = client.get(f"/login?token={gate.token}")
    assert answer.headers["location"] == "/"
    for path in ("/control", "/api/control/state", "/api/control/policy", "/api/control/stream"):
        assert client.get(path).status_code == 404
    for path in WRITE_PATHS:
        assert client.post(path, json={}, headers={"origin": ORIGIN}).status_code == 405
    assert client.get("/", headers={"host": f"localhost:{PORT}"}).status_code == 200


# --------------------------------------------------------------------------- the whole way


def test_unlock_see_approve(rig: Rig, page: Page) -> None:
    made = as_json(page.post("/api/control/unlock"))
    assert len(made["code"]) == 8
    assert as_json(page.get(f"/api/control/codes/{made['id']}"))["state"] == "waiting"
    rig.type(made["code"])
    done = as_json(page.get(f"/api/control/codes/{made['id']}"))
    page.write = done["result"]["write_token"]
    assert as_json(page.get(f"/api/control/codes/{made['id']}"))["result"] == {}
    hook, ref = page.question()
    item = as_json(page.get(f"/api/control/items/{ref}"))["item"]
    assert item["input"] == {"command": "npm test"}
    time.sleep(1.05)
    answer = page.post("/api/control/decide", {"ref": ref, "answer": "allow"})
    assert (answer.status_code, as_json(answer)) == (200, {"ok": True})
    assert hook.poll() == "allow"
    state = as_json(page.get("/api/control/state"))
    assert state["items"] == []
    assert (state["recent"][0]["ref"], state["recent"][0]["result"]) == (ref, "allow")


def test_a_second_answer_and_an_unknown_one(page: Page) -> None:
    page.unlock()
    _hook, ref = page.question()
    page.get(f"/api/control/items/{ref}")
    soon = page.post("/api/control/decide", {"ref": ref, "answer": "allow"})
    assert (soon.status_code, "second" in as_json(soon)["error"]) == (409, True)
    time.sleep(1.05)
    assert page.post("/api/control/decide", {"ref": ref, "answer": "always"}).status_code == 409
    assert page.post("/api/control/decide", {"ref": ref, "answer": "deny"}).status_code == 200
    again = page.post("/api/control/decide", {"ref": ref, "answer": "allow"})
    assert as_json(again)["error"] == "this question was answered already"


# --------------------------------------------------------------------------- the checks, one by one


@pytest.mark.parametrize("path", sorted(WRITE_PATHS))
@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({"host": f"localhost:{PORT}"}, 403),  # another user may hold that port on ::1
        ({"host": f"[::1]:{PORT}"}, 403),
        ({"host": "evil.example"}, 403),
        ({"origin": None}, 403),
        ({"origin": "null"}, 403),
        ({"origin": f"http://localhost:{PORT}"}, 403),
        ({"origin": f"http://127.0.0.1:{PORT + 1}"}, 403),
        ({"origin": "https://evil.example"}, 403),
        ({"sec_fetch_site": "same-site"}, 403),
        ({"sec_fetch_site": "cross-site"}, 403),
        ({"sec_fetch_site": "none"}, 403),
        ({"x_boundkeep_page": None}, 403),
        ({"x_boundkeep_page": "x"}, 403),
        ({"content_type": None}, 415),
        ({"content_type": "text/plain"}, 415),
        ({"content_type": "application/x-www-form-urlencoded"}, 415),
    ],
)
def test_one_wrong_header_refuses_the_write(
    page: Page, path: str, headers: dict[str, str | None], status: int
) -> None:
    page.unlock()
    before = len(page.rig.terminal)
    assert page.post(path, **headers).status_code == status
    assert len(page.rig.terminal) == before


@pytest.mark.parametrize("path", sorted(WRITE_PATHS - NO_WRITE_TOKEN))
@pytest.mark.parametrize("token", [None, "", "x", "\x00", "page"])
def test_a_write_needs_the_write_token(page: Page, path: str, token: str | None) -> None:
    page.unlock()
    offered = page.token if token == "page" else token
    assert page.post(path, x_boundkeep_write=offered).status_code == 403


@pytest.mark.parametrize("path", sorted(WRITE_PATHS))
def test_the_cookie_is_needed_too(page: Page, path: str) -> None:
    page.unlock()
    page.client.cookies.clear()
    assert page.post(path).status_code == 401


def test_the_cookie_alone_reads_the_log_and_nothing_else(page: Page) -> None:
    """C3: another user's server on this machine can be sent the cookie."""
    page.unlock()
    page.question("npm run something-private")
    assert page.client.get("/api/events").status_code == 200
    for path in ("state", "stream", "policy", "items/x", "codes/x"):
        answer = page.client.get(f"/api/control/{path}")
        assert answer.status_code == 403, path
        assert "something-private" not in answer.text
    moved = page.client.get("/control", follow_redirects=False)  # the page of 0.2.x
    assert (moved.status_code, moved.headers["location"]) == (303, "/")
    assert page.client.get("/").status_code == 200  # an empty page without its token


def test_the_page_token_alone_reads_but_does_not_answer(page: Page) -> None:
    page.unlock()
    _hook, ref = page.question()
    page.write = ""
    assert page.get(f"/api/control/items/{ref}").status_code == 200
    assert page.post("/api/control/decide", {"ref": ref, "answer": "allow"}).status_code == 403


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def test_no_other_method(page: Page, method: str) -> None:
    page.unlock()
    answer = page.client.request(method, "/api/control/decide", headers=page.headers())
    assert answer.status_code == 405


@pytest.mark.parametrize(
    "path", ["/", "/control", "/api/events", "/api/control/state", "/api/control/decide/", "/x"]
)
def test_post_is_only_for_the_write_paths(page: Page, path: str) -> None:
    page.unlock()
    assert page.post(path).status_code == 405


def test_get_does_not_write(page: Page) -> None:
    page.unlock()
    for path in WRITE_PATHS:
        assert page.get(path).status_code == 405


def test_a_large_body_is_refused(page: Page) -> None:
    page.unlock()
    text = json.dumps({"text": "x" * MAX_BODY})
    answer = page.client.post("/api/control/policy/check", content=text, headers=page.headers())
    assert answer.status_code == 413


def test_a_body_that_says_it_is_too_large_is_not_even_read(rig: Rig, page: Page) -> None:
    import asyncio

    page.unlock()
    headers = {**page.headers(), "host": f"127.0.0.1:{PORT}", "content-length": str(MAX_BODY + 1)}
    headers["cookie"] = "; ".join(f"{k}={v}" for k, v in page.client.cookies.items())
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/control/decide",
        "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
    }
    status: list[int] = []

    async def receive() -> Any:
        raise AssertionError("read")

    async def send(message: Any) -> None:
        status.append(message.get("status", 0))

    app = page.client.app
    asyncio.run(app(scope, receive, send))  # type: ignore[arg-type]
    assert status[0] == 413


def test_a_large_body_that_does_not_say_so_is_refused(page: Page) -> None:
    page.unlock()

    def parts() -> Iterator[bytes]:
        for _ in range(10):
            yield b"x" * (MAX_BODY // 8)

    answer = page.client.post("/api/control/policy/check", content=parts(), headers=page.headers())
    assert answer.status_code == 413


@pytest.mark.parametrize(
    "body",
    [b"", b"{", b"[]", b'"x"', b"\xff", b"[" * 60000],
    ids=["empty", "cut", "list", "text", "not-utf8", "deep"],
)
def test_a_body_that_is_not_an_object(page: Page, body: bytes) -> None:
    page.unlock()
    answer = page.client.post("/api/control/decide", content=body, headers=page.headers())
    assert answer.status_code == 400


def test_every_answer_carries_the_headers(page: Page) -> None:
    for answer in (page.post("/api/control/unlock"), page.get("/api/control/state")):
        assert "default-src 'none'" in answer.headers["content-security-policy"]
        assert answer.headers["cache-control"] == "no-store"
        assert "access-control-allow-origin" not in answer.headers


def test_control_and_another_address_do_not_go_together(rig: Rig) -> None:
    async def app(*_: Any) -> None: ...

    with pytest.raises(ValueError, match="only for"):
        Guard(app, port=PORT, gate=Gate(), extra_host="10.0.0.5", control=rig.control)


# --------------------------------------------------------------------------- the lock


def test_a_browser_tool_ends_this_console_for_good(rig: Rig, page: Page) -> None:
    page.unlock()
    hook, ref = page.question()
    page.get(f"/api/control/items/{ref}")
    time.sleep(1.05)
    waiting = as_json(page.post("/api/control/unlock"))  # and a code that is not typed yet
    rig.send("pre", rig.call("mcp__playwright__click", {}, session_id="other"))
    answer = page.post("/api/control/decide", {"ref": ref, "answer": "allow"})
    assert answer.status_code == 409
    assert "browser" in as_json(answer)["error"]
    assert hook.poll() == "none"
    assert as_json(page.get("/api/control/state"))["dead"]
    assert page.post("/api/control/decide", {"ref": ref, "answer": "allow"}).status_code == 403
    rig.type(waiting["code"])
    assert as_json(page.get(f"/api/control/codes/{waiting['id']}"))["state"] == "void"
    assert page.post("/api/control/unlock").status_code == 409
    assert any(line.startswith("LOCKED") for line in rig.terminal)


def test_the_heartbeat_notices_the_lock(rig: Rig) -> None:
    token = rig.unlock()
    assert rig.control.write_ok(token)
    rig.send("pre", rig.call("mcp__playwright__click", {}))
    rig.control.beat()
    assert not rig.control.write_ok(token)
    assert rig.control.dead is not None
    # each of the two would be enough: the token is gone, and a dead console accepts none
    assert rig.control._write_token is None
    rig.control._write_token = token
    assert not rig.control.write_ok(token)


def test_an_unreachable_daemon_stops_writes_and_comes_back(rig: Rig, page: Page) -> None:
    page.unlock()
    _hook, ref = page.question()
    page.get(f"/api/control/items/{ref}")
    time.sleep(1.05)
    rig.reachable = False
    answer = page.post("/api/control/decide", {"ref": ref, "answer": "allow"})
    assert answer.status_code == 503  # nobody knows whether it counted
    assert "did not answer" in as_json(answer)["error"]
    state = as_json(page.get("/api/control/state"))
    assert (state["ok"], state["dead"]) == (False, None)
    assert "unlocked" not in state  # nor whether the console is locked
    rig.reachable = True
    assert page.post("/api/control/decide", {"ref": ref, "answer": "allow"}).status_code == 200


def test_a_restarted_daemon_ends_the_console(rig: Rig, page: Page) -> None:
    page.unlock()
    rig.daemon._web = type(rig.daemon._web)(rig.daemon._log_console)
    rig.daemon._open_console_channel()  # a new key as well
    assert as_json(page.get("/api/control/state"))["dead"]
    assert page.post("/api/control/unlock").status_code == 409


def test_a_terminal_tool_voids_the_code(rig: Rig, page: Page) -> None:
    made = as_json(page.post("/api/control/unlock"))
    typing = rig.call("mcp__terminal__run_in_terminal", {"command": made["code"]})
    rig.send("pre", typing)
    rig.type(made["code"])  # what the tool would type
    assert as_json(page.get(f"/api/control/codes/{made['id']}"))["state"] == "failed"
    assert page.post("/api/control/unlock").status_code == 409  # it has not finished
    rig.send("post", typing)
    page.unlock()


def test_an_unfinished_browser_call_needs_a_yes(tmp_path: Path, monkeypatch: Any) -> None:
    rig = Rig(tmp_path / "home", monkeypatch)
    rig.send("pre", rig.call("mcp__playwright__click", {}, session_id="clicker"))
    rig.start()
    made, _ = rig.control.ask_unlock()
    rig.type(made.code)
    assert any("clicker" in line for line in rig.terminal)
    status = rig.control.confirmations.status(made.ident)
    assert status is not None
    assert status["needs_yes"]
    rig.type("yes")
    status = rig.control.confirmations.status(made.ident)
    assert status is not None
    assert status["result"]["write_token"]


def test_calls_agreed_to_at_the_start_are_not_asked_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = Rig(tmp_path / "home", monkeypatch)
    rig.send("pre", rig.call("mcp__playwright__click", {}))
    rig.control.dismissed = rig.start()["running_upto"]
    rig.unlock()


def test_locking_from_the_page(page: Page) -> None:
    page.unlock()
    old = page.write
    assert page.post("/api/control/lock").status_code == 200
    assert page.post("/api/control/decide", {"ref": "x", "answer": "allow"}).status_code == 403
    page.unlock()
    assert page.write != old


def test_a_new_unlock_replaces_the_write_token(page: Page) -> None:
    page.unlock()
    first = page.write
    page.unlock()
    answer = page.post("/api/control/decide", {"ref": "x"}, x_boundkeep_write=first)
    assert answer.status_code == 403


def test_any_page_that_logged_in_can_lock(rig: Rig, page: Page) -> None:
    page.unlock()
    assert page.post("/api/control/lock", x_boundkeep_write=None).status_code == 200
    assert rig.daemon._web.status() == "open"


def test_many_unfinished_browser_calls_do_not_lock_the_user_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = Rig(tmp_path / "home", monkeypatch)
    for _ in range(25):
        rig.send("pre", rig.call("mcp__playwright__click", {}))
    rig.start()
    made, _ = rig.control.ask_unlock()
    rig.type(made.code)
    assert any("and 5 more" in line for line in rig.terminal)
    rig.type("yes")
    status = rig.control.confirmations.status(made.ident)
    assert status is not None
    assert status["state"] == "done"


def test_an_answer_from_before_the_unlock_does_not_take_the_token_away(rig: Rig) -> None:
    real = rig.control.link.call
    late = real("pending")
    token = rig.unlock()
    rig.control.link.call = lambda op, **kw: late  # type: ignore[method-assign]
    assert rig.control.snapshot()["unlocked"] is False
    rig.control.link.call = real  # type: ignore[method-assign]
    assert rig.control.write_ok(token)
    rig.control.link.call("relock")
    rig.control.beat()
    assert not rig.control.write_ok(token)


# --------------------------------------------------------------------------- the stream


def test_the_stream_sends_changes_as_lines(rig: Rig) -> None:
    import asyncio

    rig.unlock()
    app = rig.app()
    session = rig.gate.login(rig.gate.token)
    headers = [
        (b"host", f"127.0.0.1:{PORT}".encode()),
        (b"cookie", f"{rig.gate.cookie}={session}".encode()),
        (b"x-boundkeep-page", rig.control.page_token.encode()),
    ]
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "path": "/api/control/stream",
        "raw_path": b"/api/control/stream",
        "query_string": b"",
        "headers": headers,
        "scheme": "http",
        "server": ("127.0.0.1", PORT),
        "client": ("127.0.0.1", 1),
    }
    got: list[dict[str, Any]] = []
    gone = asyncio.Event()

    async def receive() -> dict[str, Any]:
        await gone.wait()
        return {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        if message["type"] == "http.response.body" and message.get("body"):
            got.extend(json.loads(line) for line in message["body"].splitlines())

    async def run() -> None:
        task = asyncio.create_task(app(scope, receive, send))
        for _ in range(100):
            if got:
                break
            await asyncio.sleep(0.05)
        assert got[0]["items"] == []
        # having the stream open is what makes the page count as open
        hook = await asyncio.to_thread(rig.ask, {"command": "npm test"})
        assert hook.first == "ask"
        for _ in range(100):
            if got[-1].get("items"):
                break
            await asyncio.sleep(0.05)
            await asyncio.to_thread(hook.poll)
        assert len(got[-1]["items"]) == 1
        gone.set()
        await asyncio.wait_for(task, 10)

    asyncio.run(run())
