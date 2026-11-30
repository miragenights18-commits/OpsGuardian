from uuid import uuid4

import pytest

from opsguardian.agent.accounting import reference_microusd, reference_usage
from opsguardian.agent.controller import TestIncidentController
from opsguardian.domain.records import ActualUsage, UnknownUsage, UsageReservation


def test_adr0009_reference_price_rounds_up_and_keeps_combined_output_cap():
    reservation = UsageReservation(
        reservation_id=str(uuid4()), session_id=str(uuid4()), incident_id=str(uuid4()),
        requested_at="2026-11-30T00:00:00.000Z", max_input_tokens=12_000,
        max_output_tokens=2_000, reserved_microusd=8_600,
    )
    assert reference_microusd(12_000, 2_000) == 8_600
    assert reference_microusd(1, 1) == 3
    usage = reference_usage(reservation, input_tokens=12_000, visible_tokens=1_201, thinking_tokens=799)
    assert isinstance(usage, ActualUsage)
    assert usage.settled_microusd == 8_600 and usage.output_tokens == 2_000
    for visible, thinking in ((None, None), (1_201, 800), (True, 0)):
        usage = reference_usage(reservation, input_tokens=100, visible_tokens=visible, thinking_tokens=thinking)
        assert isinstance(usage, UnknownUsage) and usage.retained_microusd == 8_600


def test_s18_deterministic_provider_refuses_live_selection():
    with pytest.raises(ValueError, match="test namespace and mode"):
        TestIncidentController(None, None, "", None, "", namespace="opsguardian-live", mode="LIVE")


def test_s03_gemini_response_checks_strict_proposal_and_combined_usage():
    from opsguardian.agent.gemini_response import MODEL_ID, decode_gemini_response
    from opsguardian.domain.canonical import canonical_json

    proposal = canonical_json({
        "hypothesis": "No supported correction", "evidence_ids": [], "uncertainty": "high",
        "action": {"name": "escalate", "arguments": {"reason": "indeterminate"}},
        "expected_result": "Stop safely",
    }).decode()
    candidates = [{"finishReason": "STOP", "content": {"parts": [{"text": proposal}]}}]
    valid = {
        "modelVersion": MODEL_ID, "candidates": candidates,
        "usageMetadata": {
            "promptTokenCount": 10, "candidatesTokenCount": 1_200,
            "thoughtsTokenCount": 800, "totalTokenCount": 2_010,
        },
    }
    assert decode_gemini_response(canonical_json(valid)).thinking_tokens == 800
    for changed in (
        {"candidates": candidates * 2}, {"modelVersion": "different"},
        {"usageMetadata": valid["usageMetadata"] | {"thoughtsTokenCount": 801, "totalTokenCount": 2011}},
        {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"x":1,"x":2}'}]}}]},
    ):
        with pytest.raises(ValueError):
            decode_gemini_response(canonical_json(valid | changed))


def test_adr0009_durable_reservation_race_unknown_retention_and_stop(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import closing
    from datetime import datetime, timedelta, timezone
    from threading import Barrier

    from opsguardian.domain.records import Evidence, MonitorSample, RouteRef
    from opsguardian.store import BrokerStore, ControllerStore, StoreReader, apply_migrations, connect_sqlite
    from opsguardian.store.common import bootstrap_target_state
    from opsguardian.store.db import utc_now
    from opsguardian.store.errors import BudgetExceededError, LeaseLostError

    def future(seconds):
        return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")

    db = tmp_path / "opsguardian.db"
    apply_migrations(db)
    route = RouteRef(target_id="orders-lab", slot="A", revision_id="a" * 64, slot_epoch=1, route_epoch=1)
    session, incident_id = str(uuid4()), str(uuid4())
    with closing(connect_sqlite(db)) as conn:
        bootstrap_target_state(
            conn, registry_hash=route.revision_id, initial_route=route, session_id=session,
            session_cap_microusd=1_000_000, initial_state="RUNNING",
        )
        store = ControllerStore(conn)
        stamp = utc_now()
        sample = MonitorSample(
            sample_id=str(uuid4()), target_id=route.target_id, generation=0, observed_at=stamp,
            route=route, process_ok=True, ready_ok=False, functional_ok=False,
        )
        evidence = Evidence(
            id=str(uuid4()), incident_id=incident_id, observed_at=stamp, route=route, kind="readiness",
            source_id="monitor", trust_label="TRUSTED_OBSERVATION", excerpt="not ready", sha256="b" * 64,
            truncated=False, redaction_count=0,
        )
        _, incident, _ = store.record_monitor_sample(
            sample, failure_threshold=1, trigger_evidence=evidence, fingerprint="c" * 64,
            deadline_at=future(300),
        )
        assert incident is not None
        lease = BrokerStore(conn).acquire_lease(
            target_id=route.target_id, incident_id=incident_id, generation=0,
            expires_at=future(10), safety_deadline_at=future(390),
        )
        store.transition_incident(
            incident_id, "INVESTIGATING", expected_version=incident.version,
            satisfied=frozenset({"durable_trigger_and_lease"}),
        )

        def reservation():
            return UsageReservation(
                reservation_id=str(uuid4()), session_id=session, incident_id=incident_id,
                requested_at=utc_now(), max_input_tokens=12_000, max_output_tokens=2_000,
                reserved_microusd=8_600,
            )

        for _ in range(11):
            request = reservation()
            store.reserve_model_budget(request, authority=(lease, route))
            store.settle_model_budget(
                UnknownUsage(reservation_id=request.reservation_id, kind="unknown", retained_microusd=8_600),
                incident_id=incident_id,
            )

    barrier = Barrier(2, timeout=3)

    def compete(_):
        with closing(connect_sqlite(db)) as connection:
            barrier.wait()
            try:
                ControllerStore(connection).reserve_model_budget(reservation(), authority=(lease, route))
            except BudgetExceededError:
                return False
            return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(compete, range(2))) == [False, True]

    with closing(connect_sqlite(db)) as conn:
        reader = StoreReader(conn)
        assert reader.get_budget_summary(session).reserved_microusd == 12 * 8_600
        events, _ = reader.list_incident_events(incident_id)
        assert sum(event.event_type == "MODEL_REQUESTED" for event in events) == 12
        BrokerStore(conn).request_stop()
        with pytest.raises(LeaseLostError):
            ControllerStore(conn).reserve_model_budget(reservation(), authority=(lease, route))
        assert reader.get_budget_summary(session).reserved_microusd == 12 * 8_600
        broker = BrokerStore(conn)
        stopping = reader.get_control_snapshot()
        cancelled = broker.close_incident(
            incident_id=incident_id, expected_incident_version=reader.get_incident(incident_id).version,
            generation=stopping.generation, terminal_state="CANCELLED", outcome="cancelled",
            lease_id=lease.lease_id, satisfied=frozenset({"acknowledged_stop_and_known_unchanged_effect"}),
        )
        assert cancelled.state == "CANCELLED"
        broker.ack_stop(expected_generation=stopping.generation)
        assert broker.reset_control(expected_generation=stopping.generation).state == "RUNNING"
        assert reader.get_budget_summary(session).reserved_microusd == 12 * 8_600
