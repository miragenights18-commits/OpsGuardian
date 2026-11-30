import asyncio
import os

import httpx
import pytest

from opsguardian.agent.gemini import GENERATE_ENDPOINT, ProviderUnavailable
from opsguardian.agent.gemini_sdk import send_with_sdk
from opsguardian.domain.actions import ModelProposal
from opsguardian.domain.canonical import canonical_json, parse_json


pytestmark = pytest.mark.skipif(
    os.environ.get("OPSGUARDIAN_TEST_GEMINI_SDK") != "1",
    reason="offline SDK checks require the separately installed hash-pinned wheels",
)


def _body():
    return canonical_json({
        "systemInstruction": {"parts": [{"text": "Synthetic instructions."}]},
        "contents": [{"role": "user", "parts": [{"text": "Synthetic context."}]}],
        "generationConfig": {
            "candidateCount": 1, "maxOutputTokens": 2_000, "responseMimeType": "application/json",
            "responseJsonSchema": ModelProposal.model_json_schema(),
            "thinkingConfig": {"thinkingLevel": "MINIMAL", "includeThoughts": False},
        },
    })


@pytest.mark.parametrize("status", [200, 429, 302])
def test_pinned_sdk_routes_one_canonical_request_without_proxy_or_redirect(monkeypatch, status):
    # The offline transport is inside the request guard and cannot open a socket.
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("GOOGLE_GENAI_USE_VERTEXAI", "true")
    monkeypatch.setenv("GOOGLE_API_KEY", "ignored-environment-fixture")
    received = []

    async def handler(request):
        received.append(request)
        assert str(request.url) == GENERATE_ENDPOINT
        assert request.headers["x-goog-api-key"] == "explicit-offline-test-fixture"
        assert canonical_json(parse_json(request.content)) == _body()
        return httpx.Response(
            status, headers={"location": "https://example.invalid", "content-type": "application/json"},
            content=b"{}",
        )

    call = send_with_sdk(
        GENERATE_ENDPOINT, _body(), api_key="explicit-offline-test-fixture",
        offline_transport=httpx.MockTransport(handler),
    )
    if status == 302:
        with pytest.raises(ProviderUnavailable, match="redirect"):
            asyncio.run(call)
    else:
        assert asyncio.run(call) == (status, b"{}")
    assert len(received) == 1


def test_sdk_count_tokens_rejects_complete_developer_api_context():
    from google import genai
    from google.genai import types

    async def never_send(_):
        pytest.fail("unsupported count configuration attempted a request")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(never_send)) as http:
            with httpx.Client(transport=httpx.MockTransport(lambda _: pytest.fail("unexpected sync SDK call"))) as sync:
                client = genai.Client(
                    vertexai=False, api_key="explicit-offline-test-fixture",
                    http_options=types.HttpOptions(
                        api_version="v1beta", httpx_client=sync, httpx_async_client=http,
                        retry_options=types.HttpRetryOptions(attempts=1),
                    ),
                )
                async with client.aio as sdk:
                    with pytest.raises(ValueError, match="system_instruction.*only supported"):
                        await sdk.models.count_tokens(
                            model="gemini-3.5-flash-lite", contents="synthetic context",
                            config=types.CountTokensConfig(system_instruction="synthetic system prompt"),
                        )
                    with pytest.raises(ValueError, match="generation_config.*only supported"):
                        await sdk.models.count_tokens(
                            model="gemini-3.5-flash-lite", contents="synthetic context",
                            config=types.CountTokensConfig(
                                generation_config=types.GenerateContentConfig(
                                    response_json_schema=ModelProposal.model_json_schema()
                                )
                            ),
                        )

    asyncio.run(run())


def test_sdk_live_transport_fails_closed_before_client_initialization():
    async def run():
        async with httpx.AsyncHTTPTransport(trust_env=False) as real_transport:
            for transport in (None, real_transport):
                with pytest.raises(ProviderUnavailable, match="LIVE transport is disabled"):
                    await send_with_sdk(
                        GENERATE_ENDPOINT, _body(), api_key="explicit-offline-test-fixture",
                        offline_transport=transport,
                    )

    asyncio.run(run())
