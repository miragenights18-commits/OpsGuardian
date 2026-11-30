"""Sanitization, credential redaction, and bounded artifact persistence (S05, S10)."""

import hashlib
from pathlib import Path
import re

from opsguardian.policy.redaction import (
    MAX_ARTIFACT_BYTES,
    MAX_SUMMARY_BYTES,
    sanitize_summary,
    sanitize_text,
)

from runner.config import ensure_safe_subpath, write_bytes_atomic

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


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
