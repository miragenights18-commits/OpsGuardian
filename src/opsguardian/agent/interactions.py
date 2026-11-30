"""Fixed free-tier Gemini request format and bounded transport."""

import asyncio
from hashlib import sha256

import httpx

from opsguardian.domain.actions import ModelProposal
from opsguardian.domain.canonical import canonical_json, parse_json
from opsguardian.domain.context import ModelContext
from opsguardian.tools.registry import parse_model_proposal

from .controller import ModelReply
from .gemini import ProviderUnavailable, SYSTEM
from .gemini_response import MODEL_ID

_BASE = "https://generativelanguage.googleapis.com/v1beta"
COUNT_ENDPOINT = f"{_BASE}/models/{MODEL_ID}:countTokens"
INTERACTIONS_ENDPOINT = f"{_BASE}/interactions"
MAX_BYTES = 32_768


def prepare(context: ModelContext) -> tuple[bytes, bytes]:
    text = canonical_json({
        "trusted_instructions": SYSTEM,
        "local_response_schema": ModelProposal.model_json_schema(),
        "observations": context.model_dump(mode="json", by_alias=True, exclude_unset=True),
    }).decode()
    if len(text.encode()) > MAX_BYTES:
        raise ProviderUnavailable("Gemini prompt exceeds byte limit")
    return (
        canonical_json({"contents": [{"role": "user", "parts": [{"text": text}]}]}),
        canonical_json({
            "model": MODEL_ID, "input": text, "store": False, "background": False, "stream": False,
            "service_tier": "standard",
            "generation_config": {"max_output_tokens": 2_000, "thinking_level": "minimal",
                                  "thinking_summaries": "none"},
        }),
    )


def binding(count: bytes, inference: bytes, session_id: str, reservation_id: str) -> str:
    return sha256(canonical_json({
        "count": sha256(count).hexdigest(), "inference": sha256(inference).hexdigest(),
        "session": session_id, "reservation": reservation_id, "model": MODEL_ID,
    })).hexdigest()


def observed_usage(response: dict) -> tuple[int | None, int | None, int | None]:
    usage = response.get("usage")
    if not isinstance(usage, dict):
        return None, None, None
    fields = [usage.get(name) for name in ("total_input_tokens", "total_output_tokens", "total_thought_tokens")]
    return tuple(value if type(value) is int and value >= 0 else None for value in fields)


def decode(response: dict) -> ModelReply:
    prompt, visible, thought = observed_usage(response)
    usage = response.get("usage")
    if (
        response.get("model") != MODEL_ID or response.get("status") != "completed"
        or prompt is None or visible is None or thought is None
        or prompt > 12_000 or visible + thought > 2_000
        or type(usage.get("total_tokens")) is not int or usage["total_tokens"] != prompt + visible + thought
        or any(type(usage.get(field, 0)) is not int or usage.get(field, 0) != 0
               for field in ("total_cached_tokens", "total_tool_use_tokens"))
    ):
        raise ProviderUnavailable("invalid Gemini interaction status or token usage")
    # Current API steps use model_output blocks. Other step types can only be
    # hidden thinking metadata, never content used as a proposal.
    steps = response.get("steps")
    if not isinstance(steps, list) or not steps or not all(isinstance(step, dict) for step in steps):
        raise ProviderUnavailable("invalid Gemini response steps")
    if steps[-1].get("type") != "model_output" or any(step.get("type") != "thought" for step in steps[:-1]):
        raise ProviderUnavailable("unexpected Gemini response steps")
    parts = steps[-1].get("content")
    if not isinstance(parts, list) or len(parts) != 1 or not isinstance(parts[0], dict):
        raise ProviderUnavailable("expected one text proposal")
    part = parts[0]
    if set(part) != {"type", "text"} or part.get("type") != "text" or not isinstance(part.get("text"), str):
        raise ProviderUnavailable("unexpected Gemini output type")
    body = part["text"].encode()
    if len(body) > 8_192:
        raise ProviderUnavailable("Gemini output exceeds byte limit")
    try:
        parse_model_proposal(body)
    except RecursionError:
        raise ProviderUnavailable("Gemini proposal nesting exceeds parser limits") from None
    return ModelReply(body, prompt, visible, thought)


class FixedTransport:
    def __init__(self, key: str, *, mock: httpx.MockTransport | None = None) -> None:
        if not key or not key.isascii() or any(not c.isprintable() or c.isspace() for c in key):
            raise ProviderUnavailable("invalid explicit Gemini credential")
        self._key = key
        self._mock = mock

    async def __call__(self, endpoint: str, body: bytes) -> dict:
        if endpoint not in (COUNT_ENDPOINT, INTERACTIONS_ENDPOINT):
            raise ProviderUnavailable("unexpected Gemini endpoint")
        transport = self._mock or httpx.AsyncHTTPTransport(retries=0, trust_env=False)
        try:
            async with httpx.AsyncClient(
                transport=transport, trust_env=False, follow_redirects=False, timeout=30,
            ) as client:
                async with client.stream(
                    "POST", endpoint, content=body,
                    headers={"x-goog-api-key": self._key, "Content-Type": "application/json",
                             "Accept-Encoding": "identity"},
                ) as response:
                    if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                        raise ProviderUnavailable(f"Gemini request refused ({response.status_code})")
                    raw = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(raw) + len(chunk) > MAX_BYTES:
                            raise ProviderUnavailable("Gemini response exceeds byte limit")
                        raw.extend(chunk)
            payload = parse_json(bytes(raw))
            if not isinstance(payload, dict):
                raise ProviderUnavailable("invalid Gemini response")
            return payload
        except (httpx.HTTPError, ValueError, RecursionError) as exc:
            if isinstance(exc, ProviderUnavailable):
                raise
            raise ProviderUnavailable("Gemini transport outcome unconfirmed") from None
