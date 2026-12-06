"""The live half of the contract: the configured real backend answers, and fails, as the fakes do.

Skipped unless ``--live`` is given. It never runs in CI and never in a development agent's session
(the agent holds no key): the user runs it in their own shell, with the key in the environment
variable the policy names (``BOUNDKEEP_LLM_API_KEY`` by default) and ``BOUNDKEEP_LIVE_POLICY``
naming a policy whose ``llm_audit`` block configures the backend. Results are reported per backend,
model, version and settings (M3b, docs/llm-backends.md). Each test sends one small request (the
fixed request of ``boundkeep llm check``); ``-s`` shows what each one saw (no key, no request).

M3b added the failure half: the other transport, a wrong key (``auth``), a budget too small for
any answer (``timeout``), a model the service does not have (``http_4xx``). The local fake server
checks the same classes in ``test_backend_contract.py``; here they are checked against the
service itself, whose answers the fake only imitates.
"""

from __future__ import annotations

import os
import time
from collections.abc import Mapping
from typing import Any

import pytest

from boundkeep.audit.auditor import budget_ms
from boundkeep.audit.backends import build_backend
from boundkeep.audit.backends.base import AuditBackend, BackendError, GatedRequest
from boundkeep.audit.send_gate import gate
from boundkeep.llmcheck import CHECK_INTENT, check_action
from boundkeep.policy import load_policy
from boundkeep.policy.schema import LlmAudit
from boundkeep.session.facts import SessionFacts

# a key of the right shape that no account has: the service must refuse it (auth)
WRONG_KEY = "sk-boundkeep0live0test0not0a0real0key00"


def _settings() -> LlmAudit:
    policy_path = os.environ.get("BOUNDKEEP_LIVE_POLICY")
    if not policy_path:
        pytest.skip("set BOUNDKEEP_LIVE_POLICY to a policy with an llm_audit backend")
    llm = load_policy(policy_path).llm_audit
    if llm.backend != "openai_compatible" or llm.openai_compatible is None:
        pytest.skip("the live tests are for an openai_compatible backend")
    return llm


def _backend(llm: LlmAudit, env: Mapping[str, str] | None = None) -> AuditBackend:
    backend, why = build_backend(llm, env if env is not None else os.environ)
    assert backend is not None, why
    return backend


def _request() -> GatedRequest:
    facts = SessionFacts(known=True, tainted=False, read_untrusted=False, intents=(CHECK_INTENT,))
    gated = gate(
        (check_action(),),
        tool="Read",
        facts=facts,
        send_task_intent=True,
        intent_prompts=1,
        home=None,
    )
    assert gated.request is not None
    return gated.request


def _with(llm: LlmAudit, **change: Any) -> LlmAudit:
    assert llm.openai_compatible is not None
    block = llm.openai_compatible.model_copy(update=change)
    return llm.model_copy(update={"openai_compatible": block})


def _show(name: str, text: str) -> None:
    print(f"\n[live] {name}: {text}")


@pytest.mark.live
def test_the_configured_backend_answers_the_fixed_request_with_a_valid_verdict() -> None:
    llm = _settings()
    started = time.monotonic()
    result = _backend(llm).audit(_request(), deadline=started + budget_ms(llm) / 1000.0)
    assert result.verdict.verdict in ("allow", "ask", "deny")
    _show(
        "configured transport",
        f"verdict {result.verdict.verdict}, risk {result.verdict.risk}, "
        f"{(time.monotonic() - started) * 1000:.0f} ms, {result.attempts} attempt(s), "
        f"tokens {result.usage.as_record()}, served by {result.served_model} "
        f"({result.fingerprint})",
    )


@pytest.mark.live
def test_the_other_transport_answers_too() -> None:
    llm = _settings()
    assert llm.openai_compatible is not None
    other = "json_object" if llm.openai_compatible.transport == "tool_call" else "tool_call"
    started = time.monotonic()
    result = _backend(_with(llm, transport=other)).audit(
        _request(), deadline=started + budget_ms(llm) / 1000.0
    )
    assert result.verdict.verdict in ("allow", "ask", "deny")
    _show(
        f"transport {other}",
        f"verdict {result.verdict.verdict}, {(time.monotonic() - started) * 1000:.0f} ms, "
        f"tokens {result.usage.as_record()}",
    )


@pytest.mark.live
def test_a_wrong_key_is_an_auth_failure_and_the_key_is_not_in_the_message() -> None:
    llm = _settings()
    assert llm.openai_compatible is not None
    env = {**os.environ, llm.openai_compatible.api_key_env: WRONG_KEY}
    with pytest.raises(BackendError) as caught:
        _backend(llm, env).audit(_request(), deadline=time.monotonic() + budget_ms(llm) / 1000.0)
    assert caught.value.kind == "auth", caught.value
    assert WRONG_KEY not in str(caught.value)
    real = os.environ.get(llm.openai_compatible.api_key_env)
    assert not real or real not in str(caught.value)
    _show("wrong key", str(caught.value))


@pytest.mark.live
def test_a_budget_too_small_for_any_answer_is_a_timeout() -> None:
    llm = _settings()
    with pytest.raises(BackendError) as caught:
        _backend(llm).audit(_request(), deadline=time.monotonic() + 0.05)
    assert caught.value.kind == "timeout", caught.value
    _show("50 ms budget", str(caught.value))


@pytest.mark.live
def test_a_model_the_service_does_not_have_is_an_http_4xx() -> None:
    llm = _with(_settings(), model="boundkeep-no-such-model")
    with pytest.raises(BackendError) as caught:
        _backend(llm).audit(_request(), deadline=time.monotonic() + budget_ms(llm) / 1000.0)
    assert caught.value.kind == "http_4xx", caught.value
    _show("unknown model", str(caught.value))
