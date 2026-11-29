"""Sanitization, credential redaction, and bounded artifact persistence (S05, S10)."""

import hashlib
from pathlib import Path
import re

from opsguardian.domain.wire import Summary
from pydantic import TypeAdapter

from runner.config import ensure_safe_subpath, write_bytes_atomic

MAX_ARTIFACT_BYTES = 16 * 1024
MAX_SUMMARY_BYTES = 980
_SUMMARY_ADAPTER = TypeAdapter(Summary)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._\-+=/:]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-+=/:]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b"), "[REDACTED]"),
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z0-9_]*\s*[=:]\s*)([^\s,;\"']+)"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@"), r"\1[REDACTED]:[REDACTED]@"),
)


def _strip_control_chars(text: str, *, preserve_newlines: bool) -> str:
    chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if code == 0x7F or 0x80 <= code <= 0x9F:
            continue
        if code < 0x20:
            if preserve_newlines and ch in ("\n", "\t"):
                chars.append(ch)
            elif ch in ("\r", "\n", "\t"):
                chars.append(" ")
            continue
        chars.append(ch)
    return "".join(chars)


def _truncate_utf8(text: str, max_bytes: int, suffix: str = " [TRUNCATED]") -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    suffix_bytes = suffix.encode("utf-8")
    budget = max(0, max_bytes - len(suffix_bytes)) if max_bytes >= len(suffix_bytes) + 16 else max_bytes
    clipped = encoded[:budget].decode("utf-8", errors="ignore")
    if max_bytes >= len(suffix_bytes) + 16:
        return clipped + suffix, True
    return encoded[:max_bytes].decode("utf-8", errors="ignore"), True


def sanitize_text(
    raw: str, *, max_bytes: int = MAX_ARTIFACT_BYTES, preserve_newlines: bool = True
) -> tuple[str, int, bool]:
    """Strip control characters, redact credential patterns, and bound UTF-8 size."""
    cleaned = _strip_control_chars(raw, preserve_newlines=preserve_newlines)
    redactions = 0
    for pattern, repl in _REDACTION_RULES:
        cleaned, count = pattern.subn(repl, cleaned)
        redactions += count
    bounded, truncated = _truncate_utf8(cleaned, max_bytes)
    return bounded, redactions, truncated


def sanitize_summary(raw: str) -> str:
    """Produce a single-line bounded sanitized ToolResult.result_summary."""
    bounded, _, _ = sanitize_text(raw, max_bytes=MAX_SUMMARY_BYTES, preserve_newlines=False)
    text = bounded.strip() or "ok"
    return _SUMMARY_ADAPTER.validate_python(text)


def write_sanitized_artifact(
    artifacts_dir: Path, artifact_id: str, raw_text: str
) -> tuple[Path, str, int, int, bool]:
    """Persist a sanitized bounded artifact file and return (path, sha256, bytes, redactions, truncated)."""
    if not _UUID_RE.fullmatch(artifact_id):
        raise ValueError(f"invalid artifact_id UUID: {artifact_id}")
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    target = artifacts_dir / f"{artifact_id}.txt"
    ensure_safe_subpath(artifacts_dir, target)
    text, redactions, truncated = sanitize_text(
        raw_text, max_bytes=MAX_ARTIFACT_BYTES, preserve_newlines=True
    )
    payload = text.encode("utf-8")
    write_bytes_atomic(target, payload, mode=0o600)
    digest = hashlib.sha256(payload).hexdigest()
    return target, digest, len(payload), redactions, truncated
