import asyncio
from dataclasses import replace
from hashlib import sha256
import time

import pytest

from opsguardian.agent.gemini import GENERATE_ENDPOINT, FreeTierAuthorization, GeminiAdapter, InputTokenProof, ProviderUnavailable
from opsguardian.domain.canonical import parse_json
from opsguardian.domain.context import ModelContext


def _context():
    return ModelContext.model_validate({
        "objective": "Investigate and recover the authorized lab service or escalate safely.",
        "incident": {"state": "INVESTIGATING", "target_id": "orders-lab", "summary": "Observe"},
        "tools": [], "evidence": [], "previous_actions": [],
        "budget": {
            "remaining_decisions": 11, "remaining_tools": 24, "remaining_attempts": 3,
            "remaining_ms": 1_000, "remaining_microusd": 100_000,
        },
    })


def _approval():
    return FreeTierAuthorization(True, "standard-free", True, False, time.monotonic() + 30, True)


@pytest.mark.parametrize("case", ["missing", "expired", "paid", "billing", "prepaid", "quota", "unproven", "oversize", "schema-mismatch"])
def test_adr0009_refuses_unapproved_or_unbounded_transport(case):
    approved = _approval()
    authorization = {
        "missing": None,
        "expired": replace(approved, expires_monotonic=0),
        "paid": replace(approved, tier="paid"),
        "billing": replace(approved, billing_disabled=False),
        "prepaid": replace(approved, prepaid_credits=True),
        "quota": replace(approved, requests_available=False),
    }.get(case, approved)

    async def must_not_send(url, request):
        pytest.fail("transport called without valid authority and bounds")

    def proof(raw):
        if case == "unproven":
            return None
        if case == "schema-mismatch":
            modified = parse_json(raw)
            modified["generationConfig"].pop("responseJsonSchema")
            from opsguardian.domain.canonical import canonical_json
            raw = canonical_json(modified)
        return InputTokenProof(sha256(raw).hexdigest(), 12_001 if case == "oversize" else 1)

    adapter = GeminiAdapter(
        authorize=lambda: authorization,
        prove_input_bound=proof,
        send=must_not_send,
    )
    with pytest.raises(ProviderUnavailable):
        asyncio.run(adapter.decide(_context(), 1.0))


@pytest.mark.parametrize("status", [402, 403, 429])
def test_adr0009_billing_and_quota_errors_fence_without_retry(status):
    sent = []

    async def stub(url, request):
        payload = parse_json(request)
        sent.append(url)
        assert "tools" not in payload
        assert payload["generationConfig"]["maxOutputTokens"] == 2_000
        assert payload["generationConfig"]["candidateCount"] == 1
        return status, b""

    adapter = GeminiAdapter(authorize=_approval, prove_input_bound=lambda raw: InputTokenProof(sha256(raw).hexdigest(), 12_000), send=stub)
    for _ in range(2):
        with pytest.raises(ProviderUnavailable):
            asyncio.run(adapter.decide(_context(), 1.0))
    assert sent == [GENERATE_ENDPOINT]


def test_s18_provider_timeout_cancels_transport_and_fences_second_send():
    async def run():
        cancelled = asyncio.Event()
        times_sent = 0

        async def stub(_url, _request):
            nonlocal times_sent
            times_sent += 1
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        adapter = GeminiAdapter(
            authorize=_approval,
            prove_input_bound=lambda raw: InputTokenProof(sha256(raw).hexdigest(), 12_000),
            send=stub,
        )
        with pytest.raises(TimeoutError):
            await adapter.decide(_context(), 0.05)
        assert cancelled.is_set()
        with pytest.raises(ProviderUnavailable):
            await adapter.decide(_context(), 1.0)
        assert times_sent == 1

    asyncio.run(run())
