"""The viewer's gate and API (M5, spec §11 "Web 日志查看器", revision 65), in process.

Every check is on a real ASGI round trip (Starlette's test client): wrong Host → 403, any
method but GET/HEAD → 405, cross-site Origin or Sec-Fetch-Site → 403, no session → 401 and no
data, the one-time login, the headers on every response, and the read-only API.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")
# Starlette 1.10 warns that its test client prefers httpx2; httpx (a dependency already) works
from starlette.testclient import TestClient

from boundkeep.web.app import create_app
from boundkeep.web.logindex import LogIndex
from boundkeep.web.security import COOKIE_PREFIX, CSP, Gate
from tests.unit.test_m5_logindex import SECRET, rec, write

PORT = 47321
BASE = f"http://127.0.0.1:{PORT}"
TOKEN = "test-token-" + "x" * 30
SECURITY_HEADERS = {
    "content-security-policy": CSP,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "cache-control": "no-store",
}


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "audit.jsonl"
    write(
        path,
        rec(1, decision="deny", decided_by="rule:no-secret", rules=["no-secret"]),
        rec(2, decision="ask", decided_by="gray-unanalysed", session_id="s2"),
        rec(3, command=f"echo {SECRET}"),
    )
    return path


GATES: list[Gate] = []


def make(log: Path, **kw: Any) -> TestClient:
    gate = Gate(TOKEN)
    GATES.append(gate)  # the last one made: its cookie name is random (spec revision 66)
    app = create_app(
        LogIndex(str(log)),
        port=PORT,
        gate=gate,
        poll_s=0.05,
        keepalive_s=0.1,
        stream_limit_s=0.4,
        **kw,
    )
    return TestClient(app, base_url=BASE, follow_redirects=False)


@pytest.fixture
def client(log: Path) -> Iterator[TestClient]:
    with make(log) as c:
        yield c


@pytest.fixture
def logged_in(client: TestClient) -> TestClient:
    answer = client.get(f"/login?token={TOKEN}")
    assert answer.status_code == 303
    return client


def has_security_headers(response: Any) -> None:
    for name, value in SECURITY_HEADERS.items():
        assert response.headers.get(name) == value, name
    for name in ("access-control-allow-origin", "access-control-allow-credentials", "server"):
        assert name not in response.headers, name


# ------------------------------------------------------------------------------------- Host


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        f"evil.example:{PORT}",
        "127.0.0.1",  # no port
        f"127.0.0.1:{PORT + 1}",
        f"127.0.0.2:{PORT}",
        f"[::1]:{PORT}",
        f"0.0.0.0:{PORT}",
        "",
        f"localhost.evil.example:{PORT}",
    ],
)
def test_a_wrong_host_is_refused_before_anything_else(logged_in: TestClient, host: str) -> None:
    for path in ("/api/events", "/", f"/login?token={TOKEN}", "/static/app.js"):
        answer = logged_in.get(path, headers={"host": host})
        assert answer.status_code == 403, (host, path)
        assert b"Get-Item" not in answer.content
        has_security_headers(answer)


@pytest.mark.parametrize("host", [f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"LOCALHOST:{PORT}"])
def test_the_loopback_names_are_accepted(logged_in: TestClient, host: str) -> None:
    assert logged_in.get("/api/events", headers={"host": host}).status_code == 200


def test_unsafe_bind_adds_its_own_address(log: Path) -> None:
    with make(log, extra_host="192.0.2.7") as c:
        c.get(f"/login?token={TOKEN}")
        assert c.get("/api/events", headers={"host": f"192.0.2.7:{PORT}"}).status_code == 200
        assert c.get("/api/events", headers={"host": f"192.0.2.8:{PORT}"}).status_code == 403


# ---------------------------------------------------------------------------------- methods


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def test_only_get_and_head(logged_in: TestClient, method: str) -> None:
    answer = logged_in.request(method, "/api/events")
    assert answer.status_code == 405
    assert answer.headers["allow"] == "GET, HEAD"
    has_security_headers(answer)


def test_head_works(logged_in: TestClient) -> None:
    answer = logged_in.head("/api/events")
    assert answer.status_code == 200
    assert answer.content == b""


# ------------------------------------------------------------------------------- cross-site


@pytest.mark.parametrize(
    "origin",
    [
        "http://evil.example",
        f"http://127.0.0.1:{PORT + 1}",
        f"https://127.0.0.1:{PORT}",
        "null",
        f"http://localhost:{PORT}.evil.example",
    ],
)
def test_a_cross_site_origin_is_refused(logged_in: TestClient, origin: str) -> None:
    answer = logged_in.get("/api/events", headers={"origin": origin})
    assert answer.status_code == 403
    assert b"Get-Item" not in answer.content
    has_security_headers(answer)


def test_the_own_origin_is_accepted(logged_in: TestClient) -> None:
    for origin in (BASE, f"http://localhost:{PORT}"):
        assert logged_in.get("/api/events", headers={"origin": origin}).status_code == 200


@pytest.mark.parametrize("site", ["cross-site", "same-site", "CROSS-SITE", "weird"])
def test_a_cross_site_fetch_is_refused(logged_in: TestClient, site: str) -> None:
    answer = logged_in.get("/api/events", headers={"sec-fetch-site": site})
    assert answer.status_code == 403


@pytest.mark.parametrize("site", ["same-origin", "none"])
def test_same_origin_and_typed_navigation_are_accepted(logged_in: TestClient, site: str) -> None:
    assert logged_in.get("/api/events", headers={"sec-fetch-site": site}).status_code == 200


def test_a_header_sent_twice_matches_nothing(logged_in: TestClient) -> None:
    answer = logged_in.get(
        "/api/events", headers=[("host", f"127.0.0.1:{PORT}"), ("host", "evil.example")]
    )
    assert answer.status_code == 403
    twice = [("sec-fetch-site", "same-origin"), ("sec-fetch-site", "cross-site")]
    assert logged_in.get("/api/events", headers=twice).status_code == 403


# ------------------------------------------------------------------------------ login, 401


@pytest.mark.parametrize(
    "path",
    ["/api/events", "/api/events/1", "/api/sessions", "/api/stats", "/api/timeline?session=s1",
     "/api/stream", "/static/app.js", "/static/index.html", "/nowhere"],
)  # fmt: skip
def test_no_session_no_data(client: TestClient, path: str) -> None:
    answer = client.get(path)
    assert answer.status_code == 401
    assert b"Get-Item" not in answer.content
    assert b"function" not in answer.content
    has_security_headers(answer)


def test_the_front_page_without_a_session_only_says_how_to_log_in(client: TestClient) -> None:
    answer = client.get("/")
    assert answer.status_code == 401
    assert b"one-time link" in answer.content
    assert b"<script" not in answer.content
    has_security_headers(answer)


def test_the_token_works_once_and_becomes_a_strict_cookie(client: TestClient) -> None:
    assert client.get("/login?token=wrong").status_code == 401
    assert client.get("/login").status_code == 401
    answer = client.get(f"/login?token={TOKEN}")
    assert answer.status_code == 303
    assert answer.headers["location"] == "/"
    cookie = answer.headers["set-cookie"]
    name, value = cookie.split(";")[0].split("=", 1)
    assert name == GATES[-1].cookie
    assert name.startswith(COOKIE_PREFIX)
    assert value != TOKEN
    assert len(value) >= 40
    flags = {p.strip().lower() for p in cookie.split(";")[1:]}
    assert flags == {"httponly", "samesite=strict", "path=/"}
    has_security_headers(answer)
    assert client.get("/api/events").status_code == 200
    again = client.get(f"/login?token={TOKEN}")  # spent
    assert again.status_code == 401
    assert "set-cookie" not in again.headers


def test_the_token_given_twice_in_one_link_is_refused(client: TestClient) -> None:
    assert client.get(f"/login?token={TOKEN}&token={TOKEN}").status_code == 401
    assert client.get(f"/login?token={TOKEN}").status_code == 303  # still unspent


def test_a_guessed_or_old_cookie_gets_nothing(log: Path) -> None:
    with make(log) as c:
        name = GATES[-1].cookie
        c.cookies.set(name, "guess")
        assert c.get("/api/events").status_code == 401
        c.cookies.clear()
        c.get(f"/login?token={TOKEN}")
        session = c.cookies.get(name)
    with make(log) as other:  # a restarted viewer: the old session is not known
        other.cookies.set(GATES[-1].cookie, session or "")
        other.cookies.set(name, session or "")
        assert other.get("/api/events").status_code == 401


def test_a_second_value_of_the_session_cookie_does_not_lock_the_user_out(
    logged_in: TestClient,
) -> None:
    # revision 66 (X1 MW-2): a value planted next to the real one is ignored, not a reason to refuse
    name = GATES[-1].cookie
    session = logged_in.cookies.get(name)
    logged_in.cookies.clear()
    for cookie in (
        f"{name}={session}; {name}={session}",
        f"{name}=planted; {name}={session}",
        f"{name}={session}; {name}=planted",
        f"{name}=; {name}=x; {name}={session}",
    ):
        assert logged_in.get("/api/events", headers={"cookie": cookie}).status_code == 200
    for cookie in (f"{name}=planted; {name}=x", f"{name}=; {name}=", f"{name}={session}x"):
        assert logged_in.get("/api/events", headers={"cookie": cookie}).status_code == 401


# ------------------------------------------------------------------------------------- the API


def test_every_response_carries_the_headers(logged_in: TestClient) -> None:
    for path in ("/", "/static/app.js", "/static/app.css", "/api/events", "/api/events/999",
                 "/api/stats", "/nowhere", "/api/events?limit=x"):  # fmt: skip
        has_security_headers(logged_in.get(path))


def test_events_page_and_filters(logged_in: TestClient) -> None:
    data = logged_in.get("/api/events").json()
    assert [r["seq"] for r in data["rows"]] == [3, 2, 1]
    assert logged_in.get("/api/events?decision=deny").json()["matching"] == 1
    assert logged_in.get("/api/events?layer=gray").json()["rows"][0]["seq"] == 2
    page = logged_in.get("/api/events?limit=2").json()
    assert page["next_before"] == 2
    assert logged_in.get("/api/events?before=2").json()["rows"][0]["seq"] == 1
    assert logged_in.get("/api/events?since=2026-12-07T10:00:02Z").json()["matching"] == 2
    assert logged_in.get("/api/events?until=2026-12-07T10:00:02Z").json()["matching"] == 1


@pytest.mark.parametrize(
    "query",
    ["limit=0", "limit=201", "limit=x", "before=-1", "layer=nope", "since=yesterday",
     "decision=a&decision=b", "q=" + "x" * 201, "session=" + "s" * 201],
)  # fmt: skip
def test_bad_parameters_are_a_400(logged_in: TestClient, query: str) -> None:
    answer = logged_in.get("/api/events?" + query)
    assert answer.status_code == 400
    assert "error" in answer.json()


def test_detail_and_its_404(logged_in: TestClient) -> None:
    detail = logged_in.get("/api/events/1").json()
    assert detail["record"]["rules"] == ["no-secret"]
    assert logged_in.get("/api/events/99").status_code == 404
    assert logged_in.get("/api/events/x").status_code == 400


def test_sessions_timeline_and_stats(logged_in: TestClient) -> None:
    sessions = logged_in.get("/api/sessions").json()["sessions"]
    assert {s["session"] for s in sessions} == {"s1", "s2"}
    line = logged_in.get("/api/timeline?session=s1").json()
    assert [r["seq"] for r in line["rows"]] == [1, 3]
    assert logged_in.get("/api/timeline").status_code == 400
    stats = logged_in.get("/api/stats").json()
    assert (stats["calls"], stats["denied"], stats["asked"]) == (3, 1, 1)


def test_nothing_the_api_returns_carries_the_secret(logged_in: TestClient) -> None:
    for path in ("/api/events", "/api/events/3", "/api/timeline?session=s1", "/api/stats",
                 "/api/sessions", "/api/events?q=echo"):  # fmt: skip
        assert SECRET not in logged_in.get(path).text, path


def test_the_stream_sends_new_rows(logged_in: TestClient, log: Path) -> None:
    with logged_in.stream("GET", "/api/stream?after=1") as answer:
        assert answer.status_code == 200
        assert answer.headers["content-type"].startswith("text/event-stream")
        has_security_headers(answer)
        text = b"".join(answer.iter_bytes()).decode("utf-8")
    events = [block for block in text.split("\n\n") if block.startswith("event: rows")]
    assert events
    data = json.loads(events[0].split("data: ", 1)[1])
    assert [r["seq"] for r in data] == [2, 3]
    assert SECRET not in text
    assert ": keep-alive" in text  # the quiet part of a stream


def test_the_stream_follows_appends(logged_in: TestClient, log: Path) -> None:
    write(log, rec(4, decision="deny"))
    with logged_in.stream("GET", "/api/stream?after=3&decision=deny") as answer:
        text = b"".join(answer.iter_bytes()).decode("utf-8")
    assert '"seq":4' in text
    assert '"seq":1' not in text


def test_the_page_and_its_files(logged_in: TestClient) -> None:
    page = logged_in.get("/")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert b"/static/app.js" in page.content
    assert logged_in.get("/static/app.js").status_code == 200
    assert logged_in.get("/static/../security.py").status_code in (400, 404)
    for gone in ("/docs", "/redoc", "/openapi.json"):
        assert logged_in.get(gone).status_code == 404
