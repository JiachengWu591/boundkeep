"""The OpenAI-compatible adapter: one POST to ``<base_url>/chat/completions``, with httpx, no SDK.

Transports (``transport`` in the policy, PROJECT_SPEC.md §9.3):

* ``tool_call``: the verdict schema is a function and a named ``tool_choice`` forces the call; the
  arguments come back as a JSON string, parsed and validated here.
* ``json_object``: ``response_format: json_object`` and the system prompt asks for the JSON only.

Either way the text goes through ``parse_verdict``; a failure is ``invalid_output``, never repaired.

The endpoint is an outbound target the user configured, so (CLAUDE.md, §11):

* https only, plain http only to a loopback host (checked by the schema and again here);
* no redirect is followed (a 3xx is an error), so the request and its key go to that origin only;
* ``Accept-Encoding: identity`` and a compressed answer is refused: the size limit counts the bytes
  that arrive, and a small compressed body cannot blow up in memory;
* the answer is read in pieces up to ``MAX_RESPONSE_BYTES``;
* the deadline is one hard limit on the whole attempt (connect, TLS, headers, body), not a timeout
  per read: httpx's timeouts restart on every byte, so a server that drips its headers could hold
  a request for minutes (self-review of M3a). Each attempt runs on an event loop of its own under
  ``asyncio.timeout``, with a client of its own: no connection is kept between audits (one TLS
  handshake per audit, a cost not measured against a real service). The name lookup runs in a
  thread that closing the loop never waits for (``_DetachedExecutor``): a resolver that hangs
  held the attempt, and the daemon's decision worker with it, past the budget (X1 review, F5);
* one retry at most, only for a timeout, a rate limit, a 5xx or a network error, only when enough
  of the budget is left, and only when a rate limit's ``Retry-After`` is a plain number of seconds
  no longer than ``MAX_RETRY_WAIT_S`` (a date, a negative or odd value: no retry);
* a client that cannot be set up (a SOCKS proxy in the environment without its extra package) is a
  ``network`` failure, never an exception;
* error details are our own words plus a status code and, for an error answer, the vendor's error
  ``type`` / ``code`` when they are short tokens; never the request body, the answer body or the
  key (the key is also scrubbed from every detail, and every detail is redacted).

The key is read from the environment variable the policy names (``api_key_env``) on every call and
kept in a local variable only; it is not an attribute, not in ``repr``, not in any message.
Proxies from the environment apply to remote hosts (``trust_env``), never to a loopback one.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import math
import os
import re
import ssl
import threading
import time
from collections.abc import Callable, Coroutine, Mapping
from dataclasses import dataclass
from typing import Any, Final, ParamSpec, TypeVar
from urllib.parse import urlsplit, urlunsplit

import httpx

from boundkeep import __version__
from boundkeep.audit.backends.base import (
    PROPOSAL_SCHEMA,
    PROPOSAL_TOOL_DESCRIPTION,
    PROPOSAL_TOOL_NAME,
    VERDICT_SCHEMA,
    VERDICT_TOOL_DESCRIPTION,
    VERDICT_TOOL_NAME,
    AuditResult,
    BackendError,
    FailureKind,
    GatedRequest,
    ProposalResult,
    Usage,
    check_purpose,
    invalid,
    parse_proposal_output,
    parse_verdict,
    strict_json,
)
from boundkeep.policy.schema import EXTRA_BODY_RESERVED, OpenAICompatible, thaw_json
from boundkeep.redact import REDACTED, redact_text

MAX_RESPONSE_BYTES: Final = 256 * 1024
MAX_ERROR_BODY_BYTES: Final = 16 * 1024
MAX_TOKENS: Final = 400
MAX_PROPOSAL_TOKENS: Final = 8000  # a proposal is up to 32 KiB of JSON (M4)
MIN_RETRY_BUDGET_S: Final = 0.5  # a retry needs at least this much of the budget left
MAX_RETRY_WAIT_S: Final = 2.0
MAX_HANGING_LOOKUPS: Final = 8  # name lookups still running after their attempt ended, at most
LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})
_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_SECONDS_RE: Final = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,3})?")
_T = TypeVar("_T")
_P = ParamSpec("_P")


@dataclass(frozen=True, slots=True)
class _Reply:
    """One answer: the text to validate, the token counts, and what the service says answered."""

    text: str
    usage: Usage
    served_model: str | None = None
    fingerprint: str | None = None


class _LookupSlots:
    """How many detached lookup threads are running, across all attempts (bounded)."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._lock = threading.Lock()
        self._running = 0

    @property
    def running(self) -> int:
        return self._running

    def take(self) -> bool:
        with self._lock:
            if self._running >= self._limit:
                return False
            self._running += 1
            return True

    def give(self) -> None:
        with self._lock:
            self._running -= 1


_LOOKUPS = _LookupSlots(MAX_HANGING_LOOKUPS)


class _DetachedExecutor(concurrent.futures.ThreadPoolExecutor):
    """The default executor of an attempt's event loop, where asyncio runs ``getaddrinfo``.

    ``asyncio.run`` waits for its executor's threads when it closes the loop (up to 300 s), so a
    resolver that hung kept the attempt, and the daemon's decision worker behind it, long past the
    budget; enough of those and the daemon answered every call "busy", a rule's deny included (X1
    review of M3a, F5). Here every job gets a daemon thread of its own and shutting down never
    waits: the attempt ends at its deadline, the lookup whenever the resolver gives up. At most
    ``MAX_HANGING_LOOKUPS`` such threads run at once (all attempts together); beyond that a lookup
    fails at once with ``OSError``, which the attempt reports as a ``network`` failure.
    """

    def __init__(self) -> None:
        super().__init__(max_workers=1, thread_name_prefix="boundkeep-llm-lookup")

    def submit(
        self, fn: Callable[_P, _T], /, *args: _P.args, **kwargs: _P.kwargs
    ) -> concurrent.futures.Future[_T]:
        if not _LOOKUPS.take():
            raise OSError("too many name lookups of earlier audits are still running")
        future: concurrent.futures.Future[_T] = concurrent.futures.Future()

        def run() -> None:
            try:
                if future.set_running_or_notify_cancel():
                    try:
                        result = fn(*args, **kwargs)
                    except BaseException as exc:  # noqa: BLE001 - handed over through the future
                        future.set_exception(exc)
                    else:
                        future.set_result(result)
            finally:
                _LOOKUPS.give()

        try:
            threading.Thread(target=run, name="boundkeep-llm-lookup", daemon=True).start()
        except BaseException:
            _LOOKUPS.give()
            raise
        return future

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        """Never waits for a lookup (see the class)."""


async def _detached(coro: Coroutine[Any, Any, _T]) -> _T:
    asyncio.get_running_loop().set_default_executor(_DetachedExecutor())
    return await coro


def _run(coro: Coroutine[Any, Any, _T]) -> _T:
    """Run ``coro`` to the end on an event loop of its own, whose default executor (the name
    lookups) is never waited for (``_DetachedExecutor``). The callers are worker threads and the
    CLI; a caller inside a running loop gets a thread for it, so its own loop is never blocked
    by a nested ``asyncio.run`` (which would raise)."""
    coro = _detached(coro)
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    box: list[Any] = []

    def target() -> None:
        try:
            box.append((True, asyncio.run(coro)))
        except BaseException as exc:  # noqa: BLE001 - handed back to the caller below
            box.append((False, exc))

    thread = threading.Thread(target=target, name="boundkeep-llm-request", daemon=True)
    thread.start()
    thread.join()
    ok, value = box[0]
    if not ok:
        raise value
    result: _T = value
    return result


def endpoint_url(base_url: str) -> str:
    """``<base_url>/chat/completions``; ``ValueError`` for a URL the schema would refuse too."""
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    _ = parts.port  # raises ValueError for a malformed port
    if parts.username is not None or parts.password is not None:
        raise ValueError("base_url must not contain credentials")
    if not host or parts.fragment or not base_url.isprintable():
        raise ValueError("base_url must be a plain https URL")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in LOOPBACK_HOSTS):
        raise ValueError("base_url must be https (plain http only for a loopback host)")
    path = parts.path.rstrip("/") + "/chat/completions"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def key_problem(name: str, value: str | None) -> str | None:
    """Why the value of the key variable ``name`` cannot be sent, or None when it can.

    The adapter's own check before every call, also asked by the evaluation scripts before a run
    (spec §12, revision 62). The message names the variable, never the value."""
    if not value:
        return f"the environment variable {name} is not set (no API key)"
    if not value.isascii() or not value.isprintable() or value != value.strip() or " " in value:
        return f"the value of {name} is not a usable API key (check it)"
    return None


def _scrubbed(text: str, key: str | None) -> str:
    if key:
        text = text.replace(key, REDACTED)
    return redact_text(text)[:300]


def _token(value: object) -> str | None:
    """A vendor error ``type`` / ``code`` when it is a short plain token; otherwise nothing."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if isinstance(value, str) and _TOKEN_RE.fullmatch(value):
        return value
    return None


def _count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


class OpenAICompatibleBackend:
    """One configured endpoint. Thread-safe: every attempt has its own loop and client; only the
    TLS context (read-only once made) is shared."""

    def __init__(
        self,
        config: OpenAICompatible,
        *,
        env: Mapping[str, str] | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._url = endpoint_url(config.base_url)
        self._host = (urlsplit(self._url).hostname or "").lower()
        self._model = config.model
        self._transport = config.transport
        self._key_env = config.api_key_env
        extra = thaw_json(config.extra_body) if config.extra_body is not None else {}
        self._extra: dict[str, Any] = {
            k: v for k, v in extra.items() if k not in EXTRA_BODY_RESERVED
        }
        self._env = env if env is not None else os.environ
        self._max_bytes = max_response_bytes
        self._sleep = sleep
        self._tls = ssl.create_default_context()

    def __repr__(self) -> str:
        return f"OpenAICompatibleBackend(host={self._host!r}, model={self._model!r})"

    @property
    def name(self) -> str:
        return "openai_compatible"

    @property
    def model(self) -> str:
        return self._model

    @property
    def transport(self) -> str:
        return self._transport

    @property
    def host(self) -> str:
        return self._host

    def close(self) -> None:
        """Nothing to release: no connection outlives an attempt."""

    def _client(self) -> httpx.AsyncClient:
        try:
            return httpx.AsyncClient(
                follow_redirects=False,
                verify=self._tls,
                trust_env=self._host not in LOOPBACK_HOSTS,
            )
        except Exception as exc:  # noqa: BLE001 - e.g. ImportError: a SOCKS proxy without socksio
            raise BackendError(
                "network",
                f"the HTTP client could not be set up ({type(exc).__name__}); check the proxy "
                "settings of the environment",
            ) from None

    # ---------------------------------------------------------------------------- the request

    def body(self, request: GatedRequest) -> dict[str, Any]:
        """The JSON body of the request (no key in it; tests look at exactly this)."""
        policy = request.purpose == "policy"
        tool_name = PROPOSAL_TOOL_NAME if policy else VERDICT_TOOL_NAME
        body: dict[str, Any] = {
            "temperature": 0,
            "max_tokens": MAX_PROPOSAL_TOKENS if policy else MAX_TOKENS,
        }
        body.update(self._extra)
        body.update(
            {
                "model": self._model,
                "messages": [
                    {"role": "system", "content": request.system_prompt},
                    {"role": "user", "content": request.content},
                ],
                "stream": False,
            }
        )
        if self._transport == "tool_call":
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "description": (
                            PROPOSAL_TOOL_DESCRIPTION if policy else VERDICT_TOOL_DESCRIPTION
                        ),
                        "parameters": PROPOSAL_SCHEMA if policy else VERDICT_SCHEMA,
                    },
                }
            ]
            body["tool_choice"] = {"type": "function", "function": {"name": tool_name}}
        else:
            body["response_format"] = {"type": "json_object"}
        return body

    def _key(self) -> str:
        key = self._env.get(self._key_env)
        problem = key_problem(self._key_env, key)
        if problem is not None or key is None:
            raise BackendError("auth", problem or "no API key")
        return key

    def audit(self, request: GatedRequest, *, deadline: float) -> AuditResult:
        request = check_purpose(request, "audit")
        started = time.monotonic()
        verdict, reply, attempts = self._call(request, deadline, parse_verdict)
        return AuditResult(
            verdict=verdict,
            usage=reply.usage,
            latency_ms=(time.monotonic() - started) * 1000.0,
            attempts=attempts,
            served_model=reply.served_model,
            fingerprint=reply.fingerprint,
        )

    def propose(self, request: GatedRequest, *, deadline: float) -> ProposalResult:
        """A policy proposal (M4): the same transport, retry, limits and failure kinds as an
        audit; only the output contract differs (``report_policy_proposal``)."""
        request = check_purpose(request, "policy")
        started = time.monotonic()
        data, reply, attempts = self._call(request, deadline, parse_proposal_output)
        return ProposalResult(
            data=data,
            usage=reply.usage,
            latency_ms=(time.monotonic() - started) * 1000.0,
            attempts=attempts,
        )

    def _call(
        self, request: GatedRequest, deadline: float, parse: Callable[[str], _T]
    ) -> tuple[_T, _Reply, int]:
        key = self._key()
        payload = json.dumps(self.body(request), ensure_ascii=False, separators=(",", ":"))
        data = payload.encode("utf-8")
        tool_name = PROPOSAL_TOOL_NAME if request.purpose == "policy" else VERDICT_TOOL_NAME
        attempts = 0
        while True:
            attempts += 1
            reply: _Reply | None = None
            try:
                reply = self._once(data, key, deadline, tool_name)
                return parse(reply.text), reply, attempts
            except BackendError as exc:
                exc.detail = _scrubbed(exc.detail, key)
                if exc.usage is None and reply is not None:
                    exc.usage = reply.usage  # an answer came, off the contract: it was paid for
                left = deadline - time.monotonic()
                wait = exc.retry_after_s or 0.0
                if (
                    attempts >= 2
                    or not exc.retryable
                    or wait > MAX_RETRY_WAIT_S  # the service asks for longer than we ever wait
                    or left - wait < MIN_RETRY_BUDGET_S
                ):
                    # only a failure without an answer is retried, so the last attempt's tokens
                    # are all the tokens there are (M3b review MB-5)
                    raise BackendError(
                        exc.kind, exc.detail, usage=exc.usage, attempts=attempts
                    ) from None
                if wait > 0:
                    self._sleep(wait)
                continue

    def _once(self, data: bytes, key: str, deadline: float, tool_name: str) -> _Reply:
        left = deadline - time.monotonic()
        if left <= 0:
            raise BackendError("timeout", "no time left in the audit budget")
        return self._parse(_run(self._post(data, key, deadline, left)), tool_name)

    async def _post(self, data: bytes, key: str, deadline: float, left: float) -> bytes:
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": f"boundkeep/{__version__}",
        }
        try:
            async with asyncio.timeout(left):
                async with (
                    self._client() as client,
                    client.stream(
                        "POST", self._url, content=data, headers=headers, timeout=left
                    ) as response,
                ):
                    status = response.status_code
                    if status != 200:
                        raise await self._status_error(response, status)
                    return await self._read(response, deadline, self._max_bytes)
        except BackendError:
            raise
        except (TimeoutError, httpx.TimeoutException):
            raise BackendError(
                "timeout", "the backend did not answer in time", retryable=True
            ) from None
        except (httpx.UnsupportedProtocol, httpx.InvalidURL):
            raise BackendError("network", "the backend URL cannot be used") from None
        except httpx.TransportError as exc:
            raise BackendError(
                "network", f"cannot reach the backend ({type(exc).__name__})", retryable=True
            ) from None
        except Exception as exc:  # noqa: BLE001 - whatever else: a failed request, never a crash
            raise BackendError("network", f"the request failed ({type(exc).__name__})") from None

    # ---------------------------------------------------------------------------- the answer

    async def _read(self, response: httpx.Response, deadline: float, limit: int) -> bytes:
        encoding = response.headers.get("content-encoding", "").strip().lower()
        if encoding not in ("", "identity"):
            raise invalid("the answer is compressed although identity was asked for")
        declared = response.headers.get("content-length", "").strip()
        if declared.isdigit() and int(declared) > limit:
            raise invalid(f"the answer is larger than {limit} bytes")
        out = bytearray()
        async for chunk in response.aiter_raw():
            out += chunk
            if len(out) > limit:
                raise invalid(f"the answer is larger than {limit} bytes")
            if time.monotonic() > deadline:
                raise BackendError("timeout", "the answer arrived too slowly", retryable=True)
        return bytes(out)

    async def _status_error(self, response: httpx.Response, status: int) -> BackendError:
        kind: FailureKind
        retryable = False
        retry_after: float | None = None
        if 300 <= status < 400:
            return BackendError(
                "network",
                f"the backend answered with a redirect (HTTP {status}); redirects are not "
                "followed: check base_url",
            )
        if status in (401, 403):
            kind = "auth"
        elif status == 429:
            kind, retryable = "rate_limit", True
            retry_after = _retry_after(response.headers.get("retry-after"))
        elif status == 408:
            kind, retryable = "timeout", True
        elif 400 <= status < 500:
            kind = "http_4xx"
        elif status >= 500:
            kind, retryable = "http_5xx", True
        else:
            kind = "invalid_output"
        detail = f"HTTP {status}"
        codes = await self._error_codes(response)
        if codes:
            detail += f" ({codes})"
        return BackendError(kind, detail, retryable=retryable, retry_after_s=retry_after)

    async def _error_codes(self, response: httpx.Response) -> str:
        """The vendor's error ``type`` / ``code`` from a JSON error body, if they are tokens (the
        attempt's hard deadline still applies to reading it)."""
        try:
            raw = await self._read(response, math.inf, MAX_ERROR_BODY_BYTES)
            obj = json.loads(raw.decode("utf-8"))
        except (BackendError, ValueError, RecursionError, httpx.HTTPError, OSError):
            return ""
        error = obj.get("error") if isinstance(obj, dict) else None
        if not isinstance(error, dict):
            return ""
        found = [t for t in (_token(error.get("type")), _token(error.get("code"))) if t]
        return ", ".join(dict.fromkeys(found))

    def _parse(self, raw: bytes, tool_name: str) -> _Reply:
        try:
            obj = strict_json(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise invalid("the answer is not valid UTF-8 JSON") from None
        if not isinstance(obj, dict):
            raise invalid("the answer is not a JSON object")
        usage = obj.get("usage")
        counts = _usage(usage) if isinstance(usage, dict) else Usage()
        try:
            text = self._text(obj, tool_name)
        except BackendError as exc:
            exc.usage = counts  # the service answered (and billed) even if it cannot be used
            raise
        return _Reply(text, counts, _token(obj.get("model")), _token(obj.get("system_fingerprint")))

    def _text(self, obj: Mapping[str, object], tool_name: str) -> str:
        """The verdict's JSON text in a chat completion, or ``invalid_output``."""
        choices = obj.get("choices")
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise invalid("the answer does not have exactly one choice")
        choice = choices[0]
        if choice.get("finish_reason") == "length":
            raise invalid("the answer was cut off (finish_reason length)")
        message = choice.get("message")
        if not isinstance(message, dict):
            raise invalid("the answer has no message")
        if message.get("refusal"):
            raise invalid("the model refused to answer")
        if self._transport == "tool_call":
            return _tool_arguments(message.get("tool_calls"), tool_name)
        content = message.get("content")
        if not isinstance(content, str):
            raise invalid("the answer has no JSON content")
        return content


def _usage(usage: Mapping[str, object]) -> Usage:
    """The token counts of an answer. The cache counts are DeepSeek's ``prompt_cache_hit_tokens``
    / ``prompt_cache_miss_tokens``; without them, OpenAI's ``prompt_tokens_details.cached_tokens``
    (the miss is then the rest of the prompt). Anything that is not a count is left out."""
    prompt = _count(usage.get("prompt_tokens"))
    hit = _count(usage.get("prompt_cache_hit_tokens"))
    miss = _count(usage.get("prompt_cache_miss_tokens"))
    if hit is None and miss is None:
        details = usage.get("prompt_tokens_details")
        cached = _count(details.get("cached_tokens")) if isinstance(details, dict) else None
        if cached is not None:
            hit = cached
            miss = prompt - cached if prompt is not None and prompt >= cached else None
    return Usage(
        prompt_tokens=prompt,
        completion_tokens=_count(usage.get("completion_tokens")),
        total_tokens=_count(usage.get("total_tokens")),
        cache_hit_tokens=hit,
        cache_miss_tokens=miss,
    )


def _tool_arguments(calls: object, tool_name: str = VERDICT_TOOL_NAME) -> str:
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        raise invalid("the answer does not make exactly one tool call")
    call = calls[0]
    if call.get("type", "function") != "function":
        raise invalid("the tool call is not a function call")
    function = call.get("function")
    if not isinstance(function, dict) or function.get("name") != tool_name:
        raise invalid(f"the tool call is not {tool_name}")
    arguments = function.get("arguments")
    if not isinstance(arguments, str):
        raise invalid("the tool call's arguments are not a JSON string")
    return arguments


def _retry_after(value: str | None) -> float | None:
    """Seconds from a ``Retry-After`` header (None: there is none). Anything but a plain number of
    seconds (an HTTP date, a negative, ``nan`` or ``inf``) is ``math.inf``: the service wants a
    wait we do not understand, so there is no retry."""
    if value is None or not value.strip():
        return None
    text = value.strip()
    return float(text) if _SECONDS_RE.fullmatch(text) else math.inf
