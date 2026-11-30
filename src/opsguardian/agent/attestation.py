"""Persist operator statements separately from the broker and its wire records."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from hmac import compare_digest
import os
from pathlib import Path
import stat
from typing import Annotated, Literal

from pydantic import Field, StrictBool, model_validator

from opsguardian.domain.wire import Record, SHA, UTC, UUID

from .gemini_response import MODEL_ID

MAX_ATTESTATION_AGE = timedelta(minutes=15)
MAX_ATTESTATION_BYTES = 4096


class FreeTierAttestation(Record):
    """Operator assertion about one Gemini project, key, model and budget session."""

    project_number: Annotated[str, Field(pattern=r"^[0-9]{1,20}$")]
    session_id: UUID
    model_id: Literal[MODEL_ID]
    key_fingerprint: SHA
    tier: Literal["standard-free"]
    billing_disabled: StrictBool
    prepaid_credits: StrictBool
    quota_checked_at: UTC
    expires_at: UTC
    quota_requests_per_minute: Annotated[int, Field(ge=1)]
    quota_input_tokens_per_minute: Annotated[int, Field(ge=1)]
    quota_requests_per_day: Annotated[int, Field(ge=1)]
    remaining_generation_requests: Annotated[int, Field(ge=1, le=12)]
    remaining_count_requests: Annotated[int, Field(ge=0, le=12)]

    @model_validator(mode="after")
    def bounded_attestation(self):
        if not self.billing_disabled or self.prepaid_credits:
            raise ValueError("attestation requires disabled billing and no prepayment")
        checked = datetime.fromisoformat(self.quota_checked_at)
        expires = datetime.fromisoformat(self.expires_at)
        if not timedelta(0) < expires - checked <= MAX_ATTESTATION_AGE:
            raise ValueError("invalid free-tier attestation validity window")
        if self.remaining_generation_requests > self.quota_requests_per_day:
            raise ValueError("requested generation exceeds attested daily quota")
        return self


def key_fingerprint(key: str) -> str:
    """Bind an exact high-entropy API key without serializing the key itself."""
    if len(key) < 24 or not key.isascii() or any(c.isspace() or not c.isprintable() for c in key):
        raise ValueError("invalid private provider credential")
    return sha256(b"OpsGuardian Gemini credential binding\0" + key.encode("ascii")).hexdigest()


def save_attestation(path: Path, attestation: FreeTierAttestation) -> None:
    """Create a private attestation without replacing an existing authorization."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as file:
        file.write(attestation.wire_bytes())
        file.flush()
        os.fsync(file.fileno())
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def load_attestation(
    path: Path, *, project_number: str, session_id: str, key: str, now: datetime | None = None
) -> FreeTierAttestation:
    """Validate local scope and freshness. Only the operator can attest billing status."""
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("provider attestation must be a private regular file")
            data = file.read(MAX_ATTESTATION_BYTES + 1)
        if len(data) > MAX_ATTESTATION_BYTES:
            raise ValueError("oversized provider attestation")
        attestation = FreeTierAttestation.from_wire(data)
        now = now or datetime.now(timezone.utc)
        if (
            attestation.project_number != project_number or attestation.session_id != session_id
            or not compare_digest(attestation.key_fingerprint, key_fingerprint(key))
            or not datetime.fromisoformat(attestation.quota_checked_at) <= now < datetime.fromisoformat(attestation.expires_at)
        ):
            raise ValueError("provider attestation scope or freshness mismatch")
    except (OSError, ValueError):
        raise ValueError("provider free-tier attestation unavailable or invalid") from None
    return attestation
