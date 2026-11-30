import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from uuid import uuid4

import httpx
import pytest

from opsguardian.agent.attestation import FreeTierAttestation, key_fingerprint, load_attestation, save_attestation
from opsguardian.agent.gemini import ProviderUnavailable
from opsguardian.agent.gemini_response import MODEL_ID
from opsguardian.agent.interactions import COUNT_ENDPOINT, INTERACTIONS_ENDPOINT, FixedTransport, binding, prepare
from opsguardian.agent.live_provider import LiveJournal, LiveProvider
from opsguardian.domain.actions import tool_argument_schema
from opsguardian.domain.canonical import canonical_json, parse_json
from opsguardian.domain.context import ModelContext
from scripts import live_agent
from scripts.bootstrap import bootstrap_namespace


def context():
    return ModelContext.model_validate({
        "objective": "Investigate and recover the authorized lab service or escalate safely.",
        "incident": {"state": "INVESTIGATING", "target_id": "orders-lab", "summary": "Observe"},
        "tools": [{"name": "escalate", "schema": tool_argument_schema("escalate")}],
        "evidence": [], "previous_actions": [],
        "budget": {"remaining_decisions": 11, "remaining_tools": 24, "remaining_attempts": 3,
                   "remaining_ms": 1000, "remaining_microusd": 100_000},
    })


def fixture_reply(prompt=12_000, visible=1_500, thought=500):
    proposal = canonical_json({
        "hypothesis": "No supported correction", "evidence_ids": [], "uncertainty": "high",
        "action": {"name": "escalate", "arguments": {"reason": "indeterminate"}},
        "expected_result": "Stop safely",
    }).decode()
    return {
        "model": MODEL_ID, "status": "completed",
        "steps": [{"type": "model_output", "content": [{"type": "text", "text": proposal}]}],
        "usage": {"total_input_tokens": prompt, "total_output_tokens": visible,
                  "total_thought_tokens": thought, "total_tokens": prompt + visible + thought},
    }


def create_provider(directory: Path, handler, *, count_remaining=12, write_attestation=True):
    key = "offline-only-fixture-" + str(uuid4())
    session = str(uuid4())
    journal = LiveJournal(directory / "journal.db", session)
    now = datetime.now(timezone.utc)

    def stamp(value):
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    attestation = directory / "attestation.json"
    if write_attestation:
        save_attestation(attestation, FreeTierAttestation(
            project_number="123", session_id=session, model_id=MODEL_ID,
            key_fingerprint=key_fingerprint(key), tier="standard-free", billing_disabled=True,
            prepaid_credits=False, quota_checked_at=stamp(now), expires_at=stamp(now + timedelta(minutes=10)),
            quota_requests_per_minute=50, quota_input_tokens_per_minute=250_000, quota_requests_per_day=24,
            remaining_count_requests=count_remaining, remaining_generation_requests=12,
        ))
    return LiveProvider(
        journal=journal, key=key, project="123", attestation=attestation,
        transport=FixedTransport(key, mock=httpx.MockTransport(handler)),
    )


def test_adr0010_measured_same_immutable_text_and_observed_boundary(tmp_path):
    sent = []

    async def handler(request):
        assert request.headers["x-goog-api-key"] == provider.key
        sent.append((str(request.url), request.content))
        return httpx.Response(
            200, json={"totalTokens": 8000} if str(request.url) == COUNT_ENDPOINT else fixture_reply()
        )

    provider = create_provider(tmp_path, handler)
    reservation = str(uuid4())
    reply = asyncio.run(provider.decide_reserved(context(), 1, reservation, lambda: None))
    assert [url for url, _ in sent] == [COUNT_ENDPOINT, INTERACTIONS_ENDPOINT]
    count, inference = (parse_json(body) for _, body in sent)
    measured = count["contents"][0]["parts"][0]["text"]
    assert measured == inference["input"]
    payload = parse_json(measured.encode())
    assert set(payload) == {"trusted_instructions", "local_response_schema", "observations"}
    assert ModelContext.model_validate(payload["observations"]) == context()
    assert inference["store"] is False and inference["stream"] is False and inference["background"] is False
    assert inference["generation_config"]["max_output_tokens"] == 2_000
    assert reply.input_tokens == 12_000 and reply.visible_tokens + reply.thinking_tokens == 2_000
    provider.validate_completed(reservation)


@pytest.mark.parametrize("value", [8001, -1, True, None])
def test_adr0010_unusable_count_fences_across_restart(tmp_path, value):
    sent = []

    async def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200, json={"totalTokens": value})

    provider = create_provider(tmp_path, handler)
    with pytest.raises(ProviderUnavailable):
        asyncio.run(provider.decide_reserved(context(), 1, str(uuid4()), lambda: None))
    provider.journal = LiveJournal(provider.journal.path, provider.journal.session_id)
    with pytest.raises(ProviderUnavailable, match="fenced"):
        provider.journal.validate_session()
    with pytest.raises(ProviderUnavailable, match="fenced"):
        asyncio.run(provider.decide_reserved(context(), 1, str(uuid4()), lambda: None))
    assert sent == [COUNT_ENDPOINT]


@pytest.mark.parametrize("failure", [
    "overrun", "unknown", "unfinished", "duplicate", "quota", "redirect", "timeout", "wrong-model", "deep-json",
])
def test_adr0010_generation_failure_records_usage_and_fences(tmp_path, failure):
    sent = []

    async def handler(request):
        sent.append(str(request.url))
        if str(request.url) == COUNT_ENDPOINT:
            return httpx.Response(200, json={"totalTokens": 100})
        if failure == "quota":
            return httpx.Response(429)
        if failure == "redirect":
            return httpx.Response(307, headers={"Location": "https://example.invalid"})
        if failure == "timeout":
            await asyncio.Future()
        if failure == "deep-json":
            return httpx.Response(200, content=b"[" * 2000 + b"]" * 2000)
        response = fixture_reply(prompt=12_001, thought=501) if failure == "overrun" else fixture_reply()
        if failure == "unknown":
            del response["usage"]["total_thought_tokens"]
        if failure == "unfinished":
            response["status"] = "incomplete"
        if failure == "duplicate":
            response["steps"].append(response["steps"][0])
        if failure == "wrong-model":
            response["model"] = "different-model"
        return httpx.Response(200, json=response)

    provider = create_provider(tmp_path, handler)
    with pytest.raises((ProviderUnavailable, TimeoutError)):
        asyncio.run(provider.decide_reserved(context(), 0.1, str(uuid4()), lambda: None))
    with sqlite3.connect(provider.journal.path) as db:
        outcome, prompt, overrun = db.execute("SELECT outcome,prompt,overrun FROM requests").fetchone()
    assert outcome == "fenced"
    if failure == "overrun":
        assert prompt == 12_001 and overrun == 3
    with pytest.raises(ProviderUnavailable, match="fenced"):
        asyncio.run(provider.decide_reserved(context(), 1, str(uuid4()), lambda: None))
    assert sent == [COUNT_ENDPOINT, INTERACTIONS_ENDPOINT]


@pytest.mark.parametrize("blocked", ["authority", "attestation", "quota"])
def test_live_admission_refusal_never_opens_transport(tmp_path, blocked):
    async def handler(_):
        pytest.fail("provider contacted without authority")

    provider = create_provider(tmp_path, handler, count_remaining=0 if blocked == "quota" else 12,
                               write_attestation=blocked != "attestation")

    def authority():
        if blocked == "authority":
            raise ValueError("lease expired")

    with pytest.raises(ValueError):
        asyncio.run(provider.decide_reserved(context(), 1, str(uuid4()), authority))


def test_live_cli_requires_explicit_authorization_before_loading_any_files(monkeypatch):
    monkeypatch.setattr(live_agent, "_config", lambda _: pytest.fail("configuration unexpectedly opened"))
    with pytest.raises(SystemExit) as caught:
        live_agent.main([
            "--config-json", "/nonexistent", "run", "--project-number", "123", "--key-file", "/nonexistent",
            "--socket", "/nonexistent", "--worker-token-file", "/nonexistent",
        ])
    assert caught.value.code == 2


def test_live_cli_writes_scoped_attestation_without_provider_io(tmp_path, capsys):
    config_path = tmp_path / "config.json"
    runtime_digest = "sha256:" + "0" * 64
    assert live_agent.main([
        "--config-json", str(config_path), "configure", "--runtime-dir", str(tmp_path),
        "--runtime-image-id", runtime_digest, "--net-prefix", "172.31", "--gateway-port", "18080",
    ]) == 0
    config = live_agent._config(config_path)
    bootstrap_namespace(runtime_dir=tmp_path, runtime_digest=runtime_digest, session_cap_microusd=1_000_000)
    key = "offline-attestation-fixture-" + str(uuid4())
    key_file = tmp_path / "key"
    key_file.touch(mode=0o600)
    key_file.write_text(key)
    attest_args = [
        "--config-json", str(config_path), "attest", "--project-number", "123", "--key-file", str(key_file),
        "--confirm-billing-disabled-free-tier", "--rpm", "2", "--tpm", "12000", "--rpd", "2",
        "--count-remaining", "1", "--generation-remaining", "1",
    ]
    key_file.chmod(0o644)
    with pytest.raises(SystemExit) as refused:
        live_agent.main(attest_args)
    assert refused.value.code == 1
    error = capsys.readouterr().err
    assert "owner-only regular key file" in error and key not in error
    key_file.chmod(0o600)
    assert live_agent.main(attest_args) == 0
    assert "attestation saved" in capsys.readouterr().out
    with sqlite3.connect(config.db_path) as db:
        session = db.execute("SELECT session_id FROM usage_budget").fetchone()[0]
    path = tmp_path / "gemini-attestation.json"
    assert key.encode() not in path.read_bytes()
    verified = load_attestation(path, project_number="123", session_id=session, key=key)
    assert verified.remaining_count_requests == verified.remaining_generation_requests == 1
    with pytest.raises(SystemExit) as refused:
        live_agent.main(attest_args)
    assert refused.value.code == 1
    error = capsys.readouterr().err
    assert "attestation already exists" in error and key not in error


def test_journal_rejects_generation_with_mutated_digest(tmp_path):
    provider = create_provider(tmp_path, lambda _: pytest.fail("unexpected transport"))
    reservation = str(uuid4())
    count, generation = prepare(context())
    digest = binding(count, generation, provider.journal.session_id, reservation)
    provider.journal.start(reservation, digest, provider.validate_attestation())
    with pytest.raises(ProviderUnavailable, match="binding mismatch"):
        provider.journal.generation(reservation, "0" * 64, 8000)


@pytest.mark.parametrize("drop_at", [COUNT_ENDPOINT, INTERACTIONS_ENDPOINT])
def test_lost_lease_stops_next_request_or_rejects_late_reply(tmp_path, drop_at):
    sent = []
    has_lease = True

    async def handler(request):
        nonlocal has_lease
        endpoint = str(request.url)
        sent.append(endpoint)
        if endpoint == drop_at:
            has_lease = False
        return httpx.Response(200, json={"totalTokens": 300} if endpoint == COUNT_ENDPOINT else fixture_reply())

    def authority():
        if not has_lease:
            raise ValueError("lease expired")

    provider = create_provider(tmp_path, handler)
    with pytest.raises(ValueError, match="lease expired"):
        asyncio.run(provider.decide_reserved(context(), 1, str(uuid4()), authority))
    assert sent == ([COUNT_ENDPOINT] if drop_at == COUNT_ENDPOINT else [COUNT_ENDPOINT, INTERACTIONS_ENDPOINT])
    with pytest.raises(ProviderUnavailable, match="fenced"):
        provider.journal.validate_session()
