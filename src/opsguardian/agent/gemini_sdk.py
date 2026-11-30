"""Pinned Developer API SDK transport for the fixed Gemini generation request."""

from importlib.metadata import version

import httpx

from opsguardian.domain.canonical import canonical_json, parse_json

from .gemini import GENERATE_ENDPOINT, ProviderUnavailable
from .gemini_response import MAX_RESPONSE_BYTES, MODEL_ID

SDK_VERSION = "3.6.1"
API_BASE = "https://generativelanguage.googleapis.com"


class _ExactRequestTransport(httpx.AsyncBaseTransport):
    def __init__(self, body: bytes, inner: httpx.AsyncBaseTransport) -> None:
        self.body = body
        self.inner = inner
        self.attempted = False
        self.result: tuple[int, bytes] | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self.attempted or request.method != "POST" or str(request.url) != GENERATE_ENDPOINT:
            raise ProviderUnavailable("SDK attempted an unexpected request")
        self.attempted = True
        encoded = await request.aread()
        if len(encoded) > 32_768:
            raise ProviderUnavailable("SDK request exceeds byte limit")
        serialized = parse_json(encoded)
        thinking = serialized.get("generationConfig", {}).get("thinkingConfig")
        # SDK 3.6.1 emits snake_case inside thinkingConfig. Accept only its exact
        # known projection, then transmit the original approved REST bytes.
        if isinstance(thinking, dict) and set(thinking) == {"include_thoughts", "thinking_level"}:
            serialized["generationConfig"]["thinkingConfig"] = {
                "includeThoughts": thinking["include_thoughts"], "thinkingLevel": thinking["thinking_level"],
            }
        if canonical_json(serialized) != self.body:
            raise ProviderUnavailable("SDK serialized a different Gemini request")
        headers = request.headers.copy()
        headers.pop("Content-Length", None)
        headers["Accept-Encoding"] = "identity"
        exact = httpx.Request(
            request.method, request.url, headers=headers, content=self.body, extensions=request.extensions
        )
        reply = await self.inner.handle_async_request(exact)
        try:
            if 300 <= reply.status_code < 400:
                raise ProviderUnavailable("Gemini redirect refused")
            if reply.headers.get("content-encoding", "identity").lower() != "identity":
                raise ProviderUnavailable("unexpected Gemini response encoding")
            data = bytearray()
            async for chunk in reply.aiter_bytes():
                if len(data) + len(chunk) > MAX_RESPONSE_BYTES:
                    raise ProviderUnavailable("Gemini response exceeds byte limit")
                data.extend(chunk)
            raw = bytes(data)
            self.result = reply.status_code, raw
            return httpx.Response(reply.status_code, headers=reply.headers, content=raw)
        finally:
            await reply.aclose()

    async def aclose(self) -> None:
        await self.inner.aclose()


async def send_with_sdk(
    endpoint: str,
    body: bytes,
    *,
    api_key: str,
    offline_transport: httpx.MockTransport | None = None,
) -> tuple[int, bytes]:
    """Send one canonical request through the pinned SDK with bounded raw readback."""
    if not isinstance(offline_transport, httpx.MockTransport):
        raise ProviderUnavailable("Gemini LIVE transport is disabled pending token-bound verification")
    if endpoint != GENERATE_ENDPOINT or not api_key or api_key.strip() != api_key:
        raise ProviderUnavailable("invalid explicit Gemini transport configuration")
    try:
        if version("google-genai") != SDK_VERSION:
            raise ProviderUnavailable("unverified Gemini SDK version")
        from google import genai
        from google.genai import errors, types

        payload = parse_json(body)
        if set(payload) != {"systemInstruction", "contents", "generationConfig"}:
            raise ProviderUnavailable("unexpected Gemini request fields")
        config = payload["generationConfig"]
        if set(config) != {
            "candidateCount", "maxOutputTokens", "responseMimeType", "responseJsonSchema", "thinkingConfig"
        }:
            raise ProviderUnavailable("unexpected Gemini generation fields")
        guard = _ExactRequestTransport(body, offline_transport)

        def refuse_sync(_request: httpx.Request) -> httpx.Response:
            raise ProviderUnavailable("Gemini synchronous transport is disabled")

        async with httpx.AsyncClient(transport=guard, trust_env=False, follow_redirects=False) as asynchronous:
            with httpx.Client(
                transport=httpx.MockTransport(refuse_sync), trust_env=False, follow_redirects=False
            ) as synchronous:
                client = genai.Client(
                    vertexai=False,
                    api_key=api_key,
                    http_options=types.HttpOptions(
                        base_url=API_BASE, api_version="v1beta", timeout=30_000,
                        retry_options=types.HttpRetryOptions(attempts=1),
                        httpx_client=synchronous, httpx_async_client=asynchronous,
                    ),
                )
                async with client.aio as sdk:
                    try:
                        await sdk.models.generate_content(
                            model=MODEL_ID, contents=payload["contents"],
                            config=types.GenerateContentConfig(
                                system_instruction=types.Content.model_validate(payload["systemInstruction"]),
                                candidate_count=config["candidateCount"],
                                max_output_tokens=config["maxOutputTokens"],
                                response_mime_type=config["responseMimeType"],
                                response_json_schema=config["responseJsonSchema"],
                                thinking_config=types.ThinkingConfig.model_validate(config["thinkingConfig"]),
                                automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
                                automatic_continuation=False,
                            ),
                        )
                    except errors.APIError:
                        if guard.result is None or guard.result[0] < 400:
                            raise
        if guard.result is None:
            raise ProviderUnavailable("SDK returned no authoritative response")
        return guard.result
    except ProviderUnavailable:
        raise
    except Exception:
        raise ProviderUnavailable("Gemini SDK transport failed") from None
