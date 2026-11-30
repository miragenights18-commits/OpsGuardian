"""Decode the constrained Gemini Developer API response before proposal validation."""

from opsguardian.domain.canonical import parse_json
from opsguardian.tools.registry import parse_model_proposal

from .accounting import MAX_INPUT_TOKENS, MAX_OUTPUT_TOKENS
from .controller import ModelReply

MODEL_ID = "gemini-3.5-flash-lite"
MAX_RESPONSE_BYTES = 32_768
MAX_PROPOSAL_BYTES = 8_192


def decode_gemini_response(raw: bytes) -> ModelReply:
    """Accept one complete text proposal and bounded, consistent provider usage."""
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("Gemini response exceeds byte limit")
    payload = parse_json(raw)
    if not isinstance(payload, dict) or payload.get("modelVersion") != MODEL_ID:
        raise ValueError("unexpected Gemini model identity")
    candidates = payload.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != 1 or not isinstance(candidates[0], dict):
        raise ValueError("expected exactly one Gemini candidate")
    candidate = candidates[0]
    if candidate.get("finishReason") != "STOP":
        raise ValueError("Gemini proposal did not finish normally")
    content = candidate.get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if not isinstance(parts, list) or len(parts) != 1 or not isinstance(parts[0], dict):
        raise ValueError("expected exactly one text part")
    part = parts[0]
    if set(part) != {"text"} or not isinstance(part["text"], str):
        raise ValueError("Gemini response contains unsupported output")
    proposal = part["text"].encode("utf-8")
    if len(proposal) > MAX_PROPOSAL_BYTES:
        raise ValueError("Gemini proposal exceeds byte limit")
    parse_model_proposal(proposal)

    usage = payload.get("usageMetadata")
    if not isinstance(usage, dict):
        raise ValueError("Gemini usage unavailable")
    counts = [usage.get(field) for field in (
        "promptTokenCount", "candidatesTokenCount", "thoughtsTokenCount", "totalTokenCount",
    )]
    if any(type(count) is not int or count < 0 for count in counts):
        raise ValueError("Gemini usage is incomplete or invalid")
    prompt, visible, thinking, total = counts
    if (
        prompt > MAX_INPUT_TOKENS or visible + thinking > MAX_OUTPUT_TOKENS
        or total != prompt + visible + thinking
        or usage.get("cachedContentTokenCount", 0) != 0
        or usage.get("toolUsePromptTokenCount", 0) != 0
    ):
        raise ValueError("Gemini usage outside the approved text-only bounds")
    return ModelReply(proposal, prompt, visible, thinking)
