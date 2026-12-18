"""The routes of ``boundkeep web --control`` (spec §11 "Web 控制台的写操作", revision 70).

Everything here is behind :class:`boundkeep.web.security.Guard`, which has already checked the
host, the origin, the session cookie and the page token, and for a ``POST`` the content type, the
size of the body and the write token (except for asking for the unlock code). What remains is the
daemon's word, asked by :class:`boundkeep.web.control.Control` on the spot for every write.

``GET``  ``/control`` (leads to ``/``, the one page since revision 75), ``/api/control/state``,
``/api/control/stream`` (one JSON object per line; having it open is how the approval page counts as
open), ``/api/control/items/<ref>``, ``/api/control/codes/<id>``, ``/api/control/policy``.

``POST`` ``/api/control/unlock``, ``lock``, ``decide``, ``policy/check``, ``policy/undo``,
``policy/write``, ``policy/preview``, ``policy/send``.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from typing import Any, Final

import anyio
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

from boundkeep.web.confirm import Confirmation, Refused, Unreachable
from boundkeep.web.control import Control
from boundkeep.web.editor import EditorError, PolicyEditor, Stale

__all__ = ["control_routes"]

STREAM_POLL_S: Final = 0.7
STREAM_KEEPALIVE_S: Final = 5.0
MAX_YAML_CHARS: Final = 128 * 1024
MAX_SENTENCE_CHARS: Final = 4000


class _Bad(ValueError):
    pass


def _dumps(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()


def _json(data: Any, status: int = 200) -> Response:
    return Response(_dumps(data), status_code=status, media_type="application/json")


def _text(body: dict[str, Any], name: str, limit: int) -> str:
    value = body.get(name)
    if not isinstance(value, str) or not value:
        raise _Bad(f"{name}: a text is required")
    if len(value) > limit:
        raise _Bad(f"{name}: longer than {limit} characters")
    return value


def _code(made: tuple[Confirmation, float]) -> dict[str, Any]:
    confirmation, seconds = made
    return {"id": confirmation.ident, "code": confirmation.code, "good_for_s": seconds}


def control_routes(
    control: Control,
    editor: PolicyEditor,
    *,
    poll_s: float = STREAM_POLL_S,
    keepalive_s: float = STREAM_KEEPALIVE_S,
) -> list[Route]:
    def answering(
        handler: Callable[[Request, dict[str, Any]], Any], *, reads_body: bool
    ) -> Callable[[Request], Any]:
        async def endpoint(request: Request) -> Response:
            body: dict[str, Any] = {}
            try:
                if reads_body:
                    parsed = json.loads(await request.body())
                    if not isinstance(parsed, dict):
                        raise _Bad("the body must be a JSON object")
                    body = parsed
                return _json(await anyio.to_thread.run_sync(handler, request, body))
            except Stale as exc:
                return _json({"error": str(exc)}, 412)
            except Unreachable as exc:
                return _json({"error": str(exc), "dead": None}, 503)
            except (Refused, EditorError) as exc:
                return _json({"error": str(exc), "dead": control.dead}, 409)
            except _Bad as exc:
                return _json({"error": str(exc)}, 400)
            except (ValueError, RecursionError):
                return _json({"error": "the body is not valid JSON"}, 400)

        return endpoint

    def get(path: str, handler: Callable[[Request, dict[str, Any]], Any]) -> Route:
        return Route(path, answering(handler, reads_body=False), methods=["GET"])

    def post(path: str, handler: Callable[[Request, dict[str, Any]], Any]) -> Route:
        return Route(path, answering(handler, reads_body=True), methods=["POST"])

    # -- approvals ---------------------------------------------------------------------------

    def state(_request: Request, _body: dict[str, Any]) -> Any:
        return control.snapshot()

    def item(request: Request, _body: dict[str, Any]) -> Any:
        return {"item": control.item(str(request.path_params["ref"])[:64])}

    def code(request: Request, _body: dict[str, Any]) -> Any:
        found = control.confirmations.status(str(request.path_params["ident"])[:64])
        return found if found is not None else {"state": "void", "detail": "no such code"}

    def unlock(_request: Request, _body: dict[str, Any]) -> Any:
        return _code(control.ask_unlock())

    def lock(_request: Request, _body: dict[str, Any]) -> Any:
        control.relock()
        return {"ok": True}

    def decide(_request: Request, body: dict[str, Any]) -> Any:
        control.decide(_text(body, "ref", 64), _text(body, "answer", 16))
        return {"ok": True}

    async def stream(request: Request) -> Response:
        async def lines() -> AsyncIterator[bytes]:
            last: bytes | None = None
            quiet = 0.0
            with control.page_here():
                while not control.closing.is_set() and not await request.is_disconnected():
                    snapshot = await anyio.to_thread.run_sync(control.snapshot)
                    # the ages change every time: the page gets them when something else did
                    said = _dumps(_without_ages(snapshot))
                    if said != last or quiet >= keepalive_s:
                        last, quiet = said, 0.0
                        yield _dumps(snapshot) + b"\n"
                    await anyio.sleep(poll_s)
                    quiet += poll_s

        return StreamingResponse(
            lines(), media_type="application/x-ndjson", headers={"x-accel-buffering": "no"}
        )

    # -- the policy --------------------------------------------------------------------------

    def policy(_request: Request, _body: dict[str, Any]) -> Any:
        return editor.current()

    def check(_request: Request, body: dict[str, Any]) -> Any:
        control.check()
        return editor.check(_text(body, "text", MAX_YAML_CHARS), body.get("answer"))

    def undo(_request: Request, _body: dict[str, Any]) -> Any:
        control.check()
        return editor.check_undo()

    def write(request: Request, body: dict[str, Any]) -> Any:
        plan = editor.plan(_text(body, "plan", 64), request.headers.get("if-match"))
        return _code(control.ask_write(plan.lines, plan.write))

    def preview(_request: Request, body: dict[str, Any]) -> Any:
        control.check()
        return editor.preview(_text(body, "sentence", MAX_SENTENCE_CHARS))

    def send(_request: Request, body: dict[str, Any]) -> Any:
        control.check()
        return editor.send(_text(body, "ident", 64))

    async def page(_request: Request) -> Response:
        # no fragment in the address: the browser then keeps the one it came with
        return RedirectResponse("/", status_code=303)

    return [
        Route("/control", page, methods=["GET"]),
        get("/api/control/state", state),
        Route("/api/control/stream", stream, methods=["GET"]),
        get("/api/control/items/{ref}", item),
        get("/api/control/codes/{ident}", code),
        get("/api/control/policy", policy),
        post("/api/control/unlock", unlock),
        post("/api/control/lock", lock),
        post("/api/control/decide", decide),
        post("/api/control/policy/check", check),
        post("/api/control/policy/undo", undo),
        post("/api/control/policy/write", write),
        post("/api/control/policy/preview", preview),
        post("/api/control/policy/send", send),
    ]


def _without_ages(snapshot: dict[str, Any]) -> dict[str, Any]:
    out = dict(snapshot)
    for name in ("items", "recent"):
        rows = out.get(name)
        if isinstance(rows, list):
            out[name] = [{k: v for k, v in row.items() if k != "age_s"} for row in rows]
    return out
