from datetime import datetime, timezone
from uuid import uuid4

import pytest

from opsguardian.agent.attestation import FreeTierAttestation, key_fingerprint, load_attestation, save_attestation
from opsguardian.agent.gemini_response import MODEL_ID


def test_live_attestation_survives_reopen_and_binds_project_session_and_key(tmp_path):
    key = "offline-fixture-" + str(uuid4())
    scope = {"project_number": "123456", "session_id": str(uuid4())}
    attestation = FreeTierAttestation(
        **scope, model_id=MODEL_ID, key_fingerprint=key_fingerprint(key),
        tier="standard-free", billing_disabled=True, prepaid_credits=False,
        quota_checked_at="2026-11-30T11:00:00.000Z", expires_at="2026-11-30T11:15:00.000Z",
        quota_requests_per_minute=5, quota_input_tokens_per_minute=20_000, quota_requests_per_day=12,
        remaining_generation_requests=12, remaining_count_requests=12,
    )
    path = tmp_path / "gemini-attestation.json"
    now = datetime(2026, 11, 30, 11, 2, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="attestation unavailable"):
        load_attestation(path, **scope, key=key, now=now)
    save_attestation(path, attestation)
    assert key.encode() not in path.read_bytes()
    assert load_attestation(path, **scope, key=key, now=now) == attestation
    with pytest.raises(FileExistsError):
        save_attestation(path, attestation)
    args = scope | {"key": key, "now": now}
    for changed in (
        {"project_number": "987654"}, {"session_id": str(uuid4())},
        {"key": "offline-different-" + str(uuid4())}, {"now": now.replace(minute=15)},
    ):
        with pytest.raises(ValueError, match="attestation unavailable"):
            load_attestation(path, **(args | changed))
    path.chmod(0o644)
    with pytest.raises(ValueError, match="attestation unavailable"):
        load_attestation(path, **args)


@pytest.mark.parametrize("field, value", [
    ("tier", "paid"), ("billing_disabled", False), ("prepaid_credits", True),
    ("billing_disabled", 1), ("prepaid_credits", 0),
])
def test_live_attestation_rejects_contradictions(field, value):
    data = {
        "project_number": "123", "session_id": str(uuid4()), "model_id": MODEL_ID,
        "key_fingerprint": "0" * 64, "tier": "standard-free", "billing_disabled": True,
        "prepaid_credits": False, "quota_checked_at": "2026-11-30T11:00:00.000Z",
        "expires_at": "2026-11-30T11:15:00.000Z", "remaining_generation_requests": 1,
        "remaining_count_requests": 0,
    }
    with pytest.raises(ValueError):
        FreeTierAttestation.model_validate(data | {field: value})
