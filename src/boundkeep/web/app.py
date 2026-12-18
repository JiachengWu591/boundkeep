"""The viewer's routes: the page, its static files, the read-only JSON API and the live stream.

Spec §11 "Web 日志查看器" (revision 65). Everything here runs behind
:class:`boundkeep.web.security.Guard`; nothing writes, nothing reaches outside the machine. With
``control`` (``boundkeep web --control``, revision 70) the routes of
:mod:`boundkeep.web.controlapi` are there too; without it they do not exist.

API (all ``GET``; filters: ``since``, ``until`` as ISO times, ``session``, ``tool``, ``event``,
``decision``, ``layer``, ``rule``, ``q`` for text):

* ``/api/events?…&before=&limit=`` a page, newest first, with the cursor of the next one;
* ``/api/events/<seq>`` one record, redacted again;
* ``/api/sessions`` the sessions, most recently active first;
* ``/api/timeline?session=`` one session in order, with its taint windows;
* ``/api/stats?…`` the counts over tool calls;
* ``/api/stream?…&after=`` server-sent events: ``rows`` with new records, comments to keep the
  connection open.
"""

from __future__ import annotations

import contextlib
import datetime
import json
import threading
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from boundkeep.web.logindex import LAYERS, MAX_PAGE, LogIndex, Query
from boundkeep.web.security import Gate, Guard

if TYPE_CHECKING:
    from boundkeep.web.control import Control
    from boundkeep.web.editor import PolicyEditor

__all__ = ["STATIC", "create_app"]

STATIC = Path(__file__).resolve().parent / "static"
STREAM_POLL_S = 1.0
STREAM_KEEPALIVE_S = 15.0
_TEXT_LIMIT = 200  # a search term longer than this is refused
_FIELD_LIMIT = 200


class BadRequest(ValueError):
    pass


def _iso(value: str | None, name: str) -> float | None:
    if value is None or value == "":
        return None
    try:
        moment = datetime.datetime.fromisoformat(value)
    except ValueError:
        raise BadRequest(f"{name}: not an ISO date and time") from None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.UTC)
    return moment.timestamp()


def _field(request: Request, name: str, limit: int = _FIELD_LIMIT) -> str | None:
    values = request.query_params.getlist(name)
    if not values:
        return None
    if len(values) > 1:
        raise BadRequest(f"{name}: given more than once")
    value = values[0]
    if value == "":
        return None
    if len(value) > limit:
        raise BadRequest(f"{name}: longer than {limit} characters")
    return value


def _int(request: Request, name: str, default: int | None, low: int, high: int) -> int | None:
    value = _field(request, name)
    if value is None:
        return default
    if not value.isascii() or not value.isdigit():
        raise BadRequest(f"{name}: not a whole number")
    number = int(value)
    if not low <= number <= high:
        raise BadRequest(f"{name}: out of range")
    return number


def _query(request: Request) -> Query:
    layer = _field(request, "layer")
    if layer is not None and layer not in LAYERS:
        raise BadRequest("layer: unknown")
    return Query(
        since=_iso(_field(request, "since"), "since"),
        until=_iso(_field(request, "until"), "until"),
        session=_field(request, "session"),
        tool=_field(request, "tool"),
        event=_field(request, "event"),
        decision=_field(request, "decision"),
        layer=layer,
        rule=_field(request, "rule"),
        text=_field(request, "q", _TEXT_LIMIT),
    )


def _dumps(data: Any) -> str:
    """JSON in ASCII: a lone surrogate from a hand-edited log becomes a ``\\u`` escape instead of
    failing to encode; ``NaN`` / ``Infinity`` are refused (the index never keeps them)."""
    return json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


class _AsciiJSON(JSONResponse):
    def render(self, content: Any) -> bytes:
        return _dumps(content).encode("ascii")


def _json(data: Any, status: int = 200) -> JSONResponse:
    return _AsciiJSON(data, status_code=status)


def _resume_point(request: Request) -> int | None:
    """Where a reconnecting stream left off: the browser sends back the last ``id:`` it got."""
    value = request.headers.get("last-event-id")
    if value is None or not value.isascii() or not value.isdigit() or len(value) > 18:
        return None
    return int(value)


def create_app(
    index: LogIndex,
    *,
    port: int,
    gate: Gate,
    extra_host: str | None = None,
    poll_s: float = STREAM_POLL_S,
    keepalive_s: float = STREAM_KEEPALIVE_S,
    stream_limit_s: float | None = None,
    control: Control | None = None,
    editor: PolicyEditor | None = None,
    closing: threading.Event | None = None,
    home: Callable[[], dict[str, Any]] | None = None,
    lang: str = "en",
) -> Guard:
    """The viewer as an ASGI application, wrapped in its guard. ``stream_limit_s`` ends a live
    stream after that long (tests; None keeps it open until the browser goes). Once ``closing``
    (by default the console's own) is set the streams end: the server waits for them. ``home`` gives
    what the home page shows (``web.home``); without it there is no such page. ``lang``: the
    language the page starts with."""
    if home is not None and extra_host is not None:
        raise ValueError("the home page is only for 127.0.0.1")
    if closing is None:
        closing = control.closing if control is not None else threading.Event()
    stopping = closing.is_set

    async def refreshed() -> None:
        await anyio.to_thread.run_sync(index.refresh)

    def api(handler: Callable[[Request], Any]) -> Callable[[Request], Any]:
        async def endpoint(request: Request) -> Response:
            try:
                await refreshed()
                result = await anyio.to_thread.run_sync(handler, request)
            except BadRequest as exc:
                return _json({"error": str(exc)}, 400)
            if isinstance(result, Response):
                return result
            return _json(result)

        return endpoint

    def events(request: Request) -> Any:
        before = _int(request, "before", None, 1, 2**62)
        limit = _int(request, "limit", 50, 1, MAX_PAGE) or 50
        return index.page(_query(request), before=before, limit=limit)

    def event(request: Request) -> Any:
        raw = str(request.path_params["seq"])
        if not raw.isascii() or not raw.isdigit() or len(raw) > 18:
            raise BadRequest("not a record number")
        found = index.detail(int(raw))
        return found if found is not None else _json({"error": "no such record"}, 404)

    def sessions(request: Request) -> Any:
        limit = _int(request, "limit", MAX_PAGE, 1, MAX_PAGE) or MAX_PAGE
        return {"sessions": index.sessions(limit=limit)}

    def timeline(request: Request) -> Any:
        session = _field(request, "session")
        if session is None:
            raise BadRequest("session: required")
        return index.timeline(session)

    def stats(request: Request) -> Any:
        return index.stats(_query(request))

    async def stream(request: Request) -> Response:
        try:
            query = _query(request)
            after = _int(request, "after", None, 0, 2**62)
        except BadRequest as exc:
            return _json({"error": str(exc)}, 400)
        if request.method == "HEAD":  # the headers only: no polling for a body nobody reads
            return Response(media_type="text/event-stream")
        await refreshed()
        start = _resume_point(request)  # a reconnect goes on from its last id
        if start is None:
            start = after if after is not None else index.last_seq()

        async def body() -> AsyncIterator[bytes]:
            last = start
            quiet = 0.0
            spent = 0.0
            yield b": boundkeep stream\n\n"
            while not stopping() and not await request.is_disconnected():
                await refreshed()
                rows, last, more = await anyio.to_thread.run_sync(index.follow, query, last)
                if rows:
                    yield f"event: rows\nid: {last}\ndata: {_dumps(rows)}\n\n".encode("ascii")
                    quiet = 0.0
                elif not more:
                    quiet += poll_s
                    if quiet >= keepalive_s:
                        yield b": keep-alive\n\n"
                        quiet = 0.0
                if more:  # a burst, or far behind: go on right away, skip nothing
                    await anyio.sleep(0)
                    continue
                if stream_limit_s is not None and spent >= stream_limit_s:
                    return
                await anyio.sleep(poll_s)
                spent += poll_s

        async def seen() -> AsyncIterator[bytes]:
            # an open log page is an open page too (``Control.pages``)
            with control.page_here() if control is not None else contextlib.nullcontext():
                async for chunk in body():
                    yield chunk

        return StreamingResponse(
            seen(), media_type="text/event-stream", headers={"x-accel-buffering": "no"}
        )

    async def page(_request: Request) -> Response:
        return FileResponse(STATIC / "index.html", media_type="text/html; charset=utf-8")

    async def about(_request: Request) -> Response:
        """What this page has: the tabs and the language."""
        return _json({"home": home is not None, "control": control is not None, "lang": lang})

    async def at_home(_request: Request) -> Response:
        assert home is not None
        return _json(await anyio.to_thread.run_sync(home))

    extra: list[Route] = []
    if control is not None:
        from boundkeep.web.controlapi import control_routes

        assert editor is not None
        extra = control_routes(control, editor)
    if home is not None:
        extra.append(Route("/api/home", at_home))
    app = Starlette(
        routes=[
            *extra,
            Route("/", page),
            Route("/api/page", about),
            Route("/api/events", api(events)),
            Route("/api/events/{seq}", api(event)),
            Route("/api/sessions", api(sessions)),
            Route("/api/timeline", api(timeline)),
            Route("/api/stats", api(stats)),
            Route("/api/stream", stream),
            Mount("/static", app=StaticFiles(directory=STATIC), name="static"),
        ],
    )
    return Guard(app, port=port, gate=gate, extra_host=extra_host, control=control)
