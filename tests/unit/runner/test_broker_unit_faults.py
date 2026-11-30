"""Unit tests for A03b broker crash windows, startup reconciliation, redaction, S05/S15/S30/S32/S42/S45/S46."""

import json
from pathlib import Path
import sqlite3
from typing import Any, Literal, get_args
from uuid import uuid4

import pytest

from lab.application.config import LabConfig
from lab.verifier.suite import compute_suite_sha256
from opsguardian.domain.broker import (
    ActionEnvelope,
    CloseRequest,
    FaultRequest,
    LeaseAcquireRequest,
    Receipt,
    ResetRequest,
    StopRequest,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import (
    AssertionId,
    ArtifactRef,
    Evidence,
    MonitorSample,
    RouteRef,
)
from opsguardian.domain.wire import Slot
from opsguardian.runner_client import RunnerClient, RunnerProtocolError, RunnerTransportError
from opsguardian.store import (
    BrokerStore,
    ControllerStore,
    InvalidStateError,
    StoreReader,
    apply_migrations,
    bootstrap_target_state,
    connect_sqlite,
    utc_now,
)
from runner.config import BrokerConfig, ensure_safe_subpath
from runner.executor import BrokerExecutor, CrashWindowHooks, reconcile_startup_state
from runner.ipc.auth import BrokerCredentials
from runner.ipc.server import UdsBrokerServer
from runner.ipc.service import BrokerProtocolService
from runner.lab_ops import ContainerSnapshot, GatewayProbe, LabDockerOps
from runner.redact import MAX_ARTIFACT_BYTES, sanitize_text, write_sanitized_artifact
from scripts.bootstrap import build_baseline_artifact

REPO_ROOT = Path(__file__).resolve().parents[3]
OCI_DIGEST = "sha256:" + "1" * 64
BASELINE_ARTIFACT, _ = build_baseline_artifact(runtime_digest=OCI_DIGEST)
SUITE_SHA = compute_suite_sha256()

CREDS = BrokerCredentials(
    worker_token="unit-worker-token-0001",
    operator_token="unit-operator-token-0002",
    stop_relay_token="unit-relay-token-0003",
)

T0 = "2026-11-28T18:00:00.000Z"
T_FUTURE = "2099-11-28T18:30:00.000Z"


class _FakeLabOps:
    """Explicit TEST double for LabOperations to test crash windows and sanitization deterministically."""

    is_test_double = True

    def __init__(self, config: BrokerConfig, initial_route: RouteRef) -> None:
        self.config = config
        self.route_file_value: RouteRef | None = initial_route
        self.gateway_route: RouteRef | None = initial_route
        self.gateway_ready = True
        self.containers: dict[str, ContainerSnapshot] = {
            svc: ContainerSnapshot(
                service=svc,
                container_id=f"cid-{svc}-1",
                running=True,
                status="running",
                started_at=T0,
                image_id=OCI_DIGEST,
                exit_code=0,
            )
            for svc in ("app-a", "app-b", "catalog-a", "catalog-b", "gateway")
        }
        self.slot_configs: dict[Slot, LabConfig] = {
            "A": LabConfig(catalog_port=8001, request_timeout_ms=1000, catalog_host="catalog-a"),
            "B": LabConfig(catalog_port=8001, request_timeout_ms=1000, catalog_host="catalog-b"),
        }
        self.slot_artifacts: dict[Slot, ArtifactRef] = {
            "A": BASELINE_ARTIFACT,
            "B": BASELINE_ARTIFACT,
        }
        self.sample_logs = "normal log line\n"
        self.verifier_passed = True
        self.recreated: list[str] = []
        self.tamper_slot: Slot | None = None

    def inspect_container(self, service: str) -> ContainerSnapshot:
        return self.containers[service]

    def recreate_service(self, service: str, *, wait_running: bool = True) -> ContainerSnapshot:
        self.recreated.append(service)
        prev = self.containers[service]
        nxt = ContainerSnapshot(
            service=service,
            container_id=f"{prev.container_id}-recreated-{len(self.recreated)}",
            running=True,
            status="running",
            started_at=T0,
            image_id=OCI_DIGEST,
            exit_code=0,
        )
        self.containers[service] = nxt
        return nxt

    def stop_service(self, service: str) -> ContainerSnapshot:
        prev = self.containers[service]
        nxt = ContainerSnapshot(
            service=service,
            container_id=prev.container_id,
            running=False,
            status="exited",
            started_at=prev.started_at,
            image_id=OCI_DIGEST,
            exit_code=0,
        )
        self.containers[service] = nxt
        self.gateway_ready = False
        return nxt

    def read_logs(self, service: str, *, lines: int) -> str:
        return self.sample_logs

    def stage_slot(
        self,
        slot: Slot,
        *,
        config_obj: LabConfig,
        pricing_src: Path | None = None,
        registry_id: str = "orders-lab-baseline",
    ) -> ArtifactRef:
        if pricing_src is not None and (pricing_src.is_symlink() or not pricing_src.is_file()):
            raise ValueError("invalid pricing override")
        self.slot_configs[slot] = config_obj
        cfg_hash = canonical_sha256(config_obj.canonical_config_dict())
        src_hash = BASELINE_ARTIFACT.source_sha256 if pricing_src is None else canonical_sha256(pricing_src.read_text())
        rev_id = canonical_sha256(
            {"source_sha256": src_hash, "config_sha256": cfg_hash, "runtime_digest": OCI_DIGEST}
        )
        art = ArtifactRef(
            revision_id=rev_id,
            source_sha256=src_hash,
            config_sha256=cfg_hash,
            runtime_digest=OCI_DIGEST,
            registry_id=registry_id,
        )
        self.slot_artifacts[slot] = art
        return art

    def verify_slot_artifact(self, slot: Slot, artifact: ArtifactRef) -> bool:
        if self.tamper_slot == slot:
            return False
        return self.slot_artifacts[slot] == artifact

    def read_slot_config(self, slot: Slot) -> LabConfig:
        return self.slot_configs[slot]

    def read_slot_file(self, slot: Slot, kind: Literal["business", "config"]) -> str:
        if kind == "config":
            return json.dumps(self.slot_configs[slot].canonical_config_dict())
        return (REPO_ROOT / "lab" / "application" / "pricing.py").read_text(encoding="utf-8")

    def read_route_file(self) -> RouteRef | None:
        return self.route_file_value

    def write_route_file(self, route: RouteRef) -> None:
        self.route_file_value = route
        self.gateway_route = route

    def probe_gateway(self) -> GatewayProbe:
        return GatewayProbe(
            reachable=True,
            health_ok=True,
            ready_ok=self.gateway_ready,
            functional_ok=self.gateway_ready,
            route=self.gateway_route,
            summary="fake gateway probe",
        )

    def run_verifier(
        self,
        *,
        subject: Literal["candidate", "active"],
        slot: Slot | None = None,
        expected_route: RouteRef | None = None,
    ) -> tuple[int, str, bool]:
        assertions = [
            {
                "id": aid,
                "passed": self.verifier_passed,
                "expected_summary": "ok",
                "observed_summary": "ok" if self.verifier_passed else "mismatch",
            }
            for aid in get_args(AssertionId)
        ]
        now_ts = utc_now()
        payload: dict[str, Any] = {
            "subject": subject,
            "suite_sha256": SUITE_SHA,
            "assertions": assertions,
            "stability_samples": 3,
            "started_at": now_ts,
            "completed_at": now_ts,
            "duration_ms": 1200,
            "passed": self.verifier_passed,
            "error_code": None if self.verifier_passed else "VERIFY_FAILED",
            "observed_route_before": expected_route.model_dump(mode="json") if expected_route else None,
            "observed_route_after": expected_route.model_dump(mode="json") if expected_route else None,
        }
        return (0 if self.verifier_passed else 1), json.dumps(payload), False


def _make_config(tmp_path: Path) -> BrokerConfig:
    rt = tmp_path / "runtime"
    rt.mkdir(parents=True, exist_ok=True)
    return BrokerConfig(
        compose_file=REPO_ROOT / "compose.yaml",
        runtime_dir=rt,
        base_app_dir=REPO_ROOT / "lab" / "application",
        baseline_config_path=REPO_ROOT / "lab" / "fixtures" / "config.json",
        fault_fixtures_dir=REPO_ROOT / "lab" / "fault_fixtures",
        app_runtime_digest=OCI_DIGEST,
        known_good_artifact=BASELINE_ARTIFACT,
        expected_suite_sha256=SUITE_SHA,
    )


def _setup_db_and_incident(config: BrokerConfig, initial_route: RouteRef):
    apply_migrations(config.db_path)
    conn = connect_sqlite(config.db_path)
    bootstrap_target_state(
        conn,
        registry_hash=BASELINE_ARTIFACT.revision_id,
        initial_route=initial_route,
        session_id=str(uuid4()),
        session_cap_microusd=100_000,
        episode_id=str(uuid4()),
        generation=1,
        initial_state="RUNNING",
        now=T0,
    )
    ctrl = ControllerStore(conn)
    inc_id = str(uuid4())
    for idx in range(1, 4):
        trig = None
        if idx == 3:
            trig = Evidence(
                id=str(uuid4()),
                incident_id=inc_id,
                kind="readiness",
                source_id="monitor",
                observed_at=T0,
                route=initial_route,
                trust_label="TRUSTED_OBSERVATION",
                excerpt="503",
                sha256=canonical_sha256("503"),
                truncated=False,
                redaction_count=0,
            )
        _, inc, _ = ctrl.record_monitor_sample(
            MonitorSample(
                sample_id=str(uuid4()),
                target_id="orders-lab",
                generation=1,
                observed_at=T0,
                route=initial_route,
                process_ok=True,
                ready_ok=False,
                functional_ok=False,
            ),
            trigger_evidence=trig,
            incident_id=inc_id,
            fingerprint="a" * 64,
            deadline_at=T_FUTURE,
        )
    assert inc is not None
    return conn, inc_id


def _envelope(
    action_id: str,
    incident_id: str,
    lease_id: str,
    op: dict[str, Any],
    *,
    route: RouteRef,
    decision_id: str | None = None,
    generation: int = 1,
    deadline: str = T_FUTURE,
) -> ActionEnvelope:
    payload: dict[str, Any] = {
        "protocol_version": "2.3",
        "action_id": action_id,
        "incident_id": incident_id,
        "target_id": "orders-lab",
        "lease_id": lease_id,
        "generation": generation,
        "expected_route": route.model_dump(mode="json"),
        "deadline_at": deadline,
        "policy_version": "1",
        "operation": op,
    }
    if decision_id is not None:
        payload["decision_id"] = decision_id
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})


def _record_dummy_decision(
    conn,
    incident_id: str,
    decision_id: str,
    route: RouteRef,
    *,
    action: dict[str, Any] | None = None,
    with_route_evidence: bool = True,
) -> str:
    ev_id = str(uuid4())
    ctrl = ControllerStore(conn)
    ev_kwargs: dict[str, Any] = {
        "id": ev_id,
        "incident_id": incident_id,
        "kind": "readiness",
        "source_id": "gateway",
        "observed_at": T0,
        "trust_label": "TRUSTED_OBSERVATION",
        "excerpt": "503",
        "sha256": canonical_sha256("503"),
        "truncated": False,
        "redaction_count": 0,
    }
    if with_route_evidence:
        ev_kwargs["route"] = route
    ctrl.append_evidence(Evidence(**ev_kwargs))
    from opsguardian.domain.context import Decision
    from opsguardian.domain.records import UsageReservation

    sess_id = conn.execute("SELECT session_id FROM usage_budget LIMIT 1").fetchone()["session_id"]
    res_id = str(uuid4())
    ctrl.reserve_model_budget(
        UsageReservation(
            reservation_id=res_id,
            session_id=sess_id,
            incident_id=incident_id,
            requested_at=T0,
            max_input_tokens=100,
            max_output_tokens=100,
            reserved_microusd=0,
        )
    )
    ctrl.record_decision(
        Decision(
            decision_id=decision_id,
            incident_id=incident_id,
            model_id="test-model",
            prompt_version="1",
            created_at=T0,
            duration_ms=5,
            hypothesis="check config",
            evidence_ids=[ev_id],
            uncertainty="low",
            action=action or {"name": "stage_known_good", "arguments": {}},
            expected_result="healthy candidate",
        ),
        reservation_id=res_id,
    )
    return ev_id


def _prepare_verified_candidate(
    conn,
    inc_id: str,
    lease_id: str,
    worker: RunnerClient,
    route: RouteRef,
    *,
    transition_to_promoting: bool = False,
) -> tuple[str, str, int]:
    ctrl = ControllerStore(conn)
    dec_id = str(uuid4())
    _record_dummy_decision(conn, inc_id, dec_id, route)

    v = StoreReader(conn).get_incident(inc_id).version
    for nxt, sat in (
        ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
        ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
        ("EXECUTING", frozenset({"policy_intent_and_lease"})),
    ):
        v = ctrl.transition_incident(
            inc_id,
            nxt,  # type: ignore[arg-type]
            expected_version=v,
            satisfied=sat,
        ).version

    a_create = str(uuid4())
    env_c = _envelope(
        a_create,
        inc_id,
        lease_id,
        {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
        route=route,
        decision_id=dec_id,
    )
    ctrl.record_action_intent(env_c, intended_effect="mutation", charge_attempt=True)
    _, rec_c = worker.dispatch(env_c)
    assert isinstance(rec_c, Receipt) and rec_c.phase == "FINISHED" and rec_c.result.candidate is not None
    cand_id = rec_c.result.candidate.candidate_id

    v = ctrl.transition_incident(
        inc_id,
        "VERIFYING_CANDIDATE",
        expected_version=v,
        satisfied=frozenset({"candidate_prepared"}),
        candidate_id=cand_id,
        recovery_mode="candidate",
    ).version

    a_ver = str(uuid4())
    env_v = _envelope(
        a_ver,
        inc_id,
        lease_id,
        {"name": "verify_candidate", "arguments": {"candidate_id": cand_id}},
        route=route,
    )
    ctrl.record_action_intent(env_v)
    _, rec_v = worker.dispatch(env_v)
    assert isinstance(rec_v, Receipt) and rec_v.verification is not None and rec_v.verification.passed

    if transition_to_promoting:
        v = ctrl.transition_incident(
            inc_id,
            "PROMOTING",
            expected_version=v,
            satisfied=frozenset({"bound_verification_and_reserve"}),
        ).version
    return cand_id, rec_v.verification.verification_id, v


def test_crash_hooks_require_explicit_flag_and_redact_symlink_paths(tmp_path):
    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, _ = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        with pytest.raises(ValueError, match="allow_crash_hooks=True"):
            BrokerExecutor(conn, cfg, lab, crash_hooks=CrashWindowHooks(), allow_crash_hooks=False)

        with pytest.raises(ValueError, match="disallowed compose service"):
            LabDockerOps(cfg).inspect_container("arbitrary-shell")

        # S05: Symlink and traversal rejection + valid sanitized artifact sizing.
        sym = cfg.runtime_dir / "link.txt"
        sym.symlink_to("/etc/passwd")
        with pytest.raises(ValueError, match="symlink"):
            ensure_safe_subpath(cfg.runtime_dir, sym)
        with pytest.raises(ValueError, match="escapes root"):
            ensure_safe_subpath(cfg.runtime_dir, cfg.runtime_dir / ".." / "escape.txt")

        raw_secret = (
            "Authorization: Bearer top-secret-123456\n"
            "MODEL_API_KEY=sk-proj-verysecretvalue\n"
            "https://alice:hunter2@example.com/api\n"
            + ("x" * (MAX_ARTIFACT_BYTES + 200))
        )
        art_path, sha, byte_count, redactions, truncated = write_sanitized_artifact(
            cfg.artifacts_dir, str(uuid4()), raw_secret
        )
        saved = art_path.read_text(encoding="utf-8")
        assert redactions >= 3 and truncated is True
        assert byte_count <= MAX_ARTIFACT_BYTES and len(sha) == 64
        assert "top-secret-123456" not in saved and "sk-proj-verysecretvalue" not in saved and "hunter2" not in saved
        sanitized_small, cnt, _ = sanitize_text("ok \x00\x07line")
        assert "\x00" not in sanitized_small and "\x07" not in sanitized_small and cnt == 0
    finally:
        conn.close()


def test_crash_after_pointer_write_reconciles_to_unknown_and_fences_without_replay(tmp_path):
    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        sock = tmp_path / "run" / "broker.sock"
        ex = BrokerExecutor(
            conn,
            cfg,
            lab,
            crash_hooks=CrashWindowHooks(fail_after_pointer_write=True),
            allow_crash_hooks=True,
        )
        svc = BrokerProtocolService(conn, executor=ex)
        ctrl = ControllerStore(conn)
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                cand_id, ver_id, _ = _prepare_verified_candidate(
                    conn, inc_id, lease.lease_id, worker, init_route, transition_to_promoting=True
                )
                promo_id = str(uuid4())
                env_p = _envelope(
                    promo_id,
                    inc_id,
                    lease.lease_id,
                    {"name": "promote_candidate", "arguments": {"candidate_id": cand_id, "verification_id": ver_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(env_p, intended_effect="mutation")
                a_rec = str(uuid4())
                env_rec_stale = _envelope(
                    a_rec,
                    inc_id,
                    lease.lease_id,
                    {"name": "reconcile", "arguments": {"action_id": promo_id}},
                    route=init_route,
                    generation=1,
                )
                ctrl.record_action_intent(env_rec_stale, intended_effect="reconcile")
                with pytest.raises(RunnerProtocolError) as exc:
                    worker.dispatch(env_p)
                assert exc.value.status_code == 503

        # Simulate process restart: reconcile_startup_state observes swapped pointer + pending journal.
        snap = reconcile_startup_state(conn, cfg, lab)
        assert snap.state == "RECOVERY_REQUIRED" and snap.reconciled is False
        rec = StoreReader(conn).get_receipt(promo_id)
        assert rec.phase == "UNKNOWN"
        # Startup reconciliation closed the interrupted incident and cleared stale lease.
        closed_inc = StoreReader(conn).get_incident(inc_id)
        assert closed_inc.state == "RECOVERY_REQUIRED" and closed_inc.terminal_at is not None
        assert StoreReader(conn).get_lease("orders-lab") is None

        # Retrying same action or new mutation is blocked while fenced.
        svc2 = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab))
        sock2 = tmp_path / "run2" / "broker.sock"
        with UdsBrokerServer(sock2, svc2, CREDS):
            with RunnerClient(sock2, token=CREDS.worker_token) as worker2:
                st_dup, r_dup = worker2.dispatch(env_p)
                assert st_dup == 200 and r_dup.phase == "UNKNOWN"
                # Dispatching reconcile under old generation=1 is rejected (409 STALE_GENERATION).
                with pytest.raises(RunnerProtocolError) as exc_rec_sg:
                    worker2.dispatch(env_rec_stale)
                assert exc_rec_sg.value.status_code == 409 and exc_rec_sg.value.error.error.code == "STALE_GENERATION"
                # Recording fresh controller intent on startup-closed incident is rejected.
                with pytest.raises(InvalidStateError):
                    ctrl.record_action_intent(
                        _envelope(
                            str(uuid4()),
                            inc_id,
                            lease.lease_id,
                            {"name": "reconcile", "arguments": {"action_id": promo_id}},
                            route=init_route,
                            generation=snap.generation,
                        ),
                        intended_effect="reconcile",
                    )

                # Reconcile execution over broker executor records ACTION_RECONCILED ('applied') without replay.
                env_rec = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "reconcile", "arguments": {"action_id": promo_id}},
                    route=init_route,
                    generation=snap.generation,
                )
                BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab)).executor.execute(env_rec)  # type: ignore[union-attr]
                rec_rows = conn.execute(
                    "SELECT effect FROM action_reconciliations WHERE action_id = ?", (promo_id,)
                ).fetchall()
                assert len(rec_rows) == 1 and rec_rows[0]["effect"] == "applied"
                assert StoreReader(conn).get_receipt(promo_id).reconciliation is not None

                # Operator reset while RECOVERY_REQUIRED & unreconciled is rejected -> 409.
                with RunnerClient(sock2, token=CREDS.operator_token) as operator2:
                    with pytest.raises(RunnerProtocolError) as exc_res:
                        operator2.reset(
                            ResetRequest(
                                protocol_version="2.3", expected_generation=snap.generation, confirm=True
                            )
                        )
                    assert exc_res.value.status_code == 409
    finally:
        conn.close()


def test_pointer_abort_before_write_and_dependency_metadata_fence(tmp_path):
    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        ex = BrokerExecutor(
            conn,
            cfg,
            lab,
            crash_hooks=CrashWindowHooks(
                fail_before_pointer_write=True, fail_after_restart_before_metadata=True
            ),
            allow_crash_hooks=True,
        )
        svc = BrokerProtocolService(conn, executor=ex)
        ctrl = ControllerStore(conn)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                cand_id, ver_id, v = _prepare_verified_candidate(
                    conn, inc_id, lease.lease_id, worker, init_route, transition_to_promoting=True
                )
                promo_id = str(uuid4())
                env_p = _envelope(
                    promo_id,
                    inc_id,
                    lease.lease_id,
                    {"name": "promote_candidate", "arguments": {"candidate_id": cand_id, "verification_id": ver_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(env_p, intended_effect="mutation")
                st, r_fail = worker.dispatch(env_p)
                assert st == 200 and r_fail.phase == "FINISHED" and r_fail.result.status == "FAILED"
                assert r_fail.result.effect == "none"
                assert worker.get_control().route == init_route

                # Discard candidate cleanly and return to INVESTIGATING under ADR 0007 before dependency restart.
                e_disc = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "discard_candidate", "arguments": {"candidate_id": cand_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_disc, intended_effect="mutation")
                _, r_disc = worker.dispatch(e_disc)
                assert r_disc.phase == "FINISHED" and r_disc.result.status == "OK"

                from opsguardian.domain.transitions import PromotionRetry

                inc_now = StoreReader(conn).get_incident(inc_id)
                lease_row = StoreReader(conn).get_lease("orders-lab")
                assert lease_row is not None
                retry_proof = PromotionRetry(
                    promotion=r_fail,
                    promotion_intent=env_p,
                    discarded_candidate_id=cand_id,
                    base_route=init_route,
                    observed_route=init_route,
                    discard_succeeded=True,
                    fenced=False,
                    remaining_normal_ops=10,
                )
                v = ctrl.transition_incident(
                    inc_id,
                    "INVESTIGATING",
                    expected_version=v,
                    satisfied=frozenset(),
                    promotion_retry=(lease_row, worker.get_control(), retry_proof, T0),
                    clear_candidate=True,
                ).version

                # Inspect dependency (simulate stopped catalog) before restart_dependency.
                lab.stop_service("catalog-a")
                dec_probe = str(uuid4())
                _record_dummy_decision(
                    conn, inc_id, dec_probe, init_route, action={"name": "probe_dependency", "arguments": {}}
                )
                e_probe = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "inspect_dependency", "arguments": {}},
                    route=init_route,
                    decision_id=dec_probe,
                )
                ctrl.record_action_intent(e_probe)
                _, r_probe = worker.dispatch(e_probe)
                assert r_probe.phase == "FINISHED" and "running=False" in r_probe.result.result_summary

                for nxt, sat in (
                    ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                    ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                ):
                    v = ctrl.transition_incident(
                        inc_id,
                        nxt,  # type: ignore[arg-type]
                        expected_version=v,
                        satisfied=sat,
                    ).version

                # Dependency restart where metadata write fails -> UNKNOWN + RECOVERY_REQUIRED.
                dec_dep = str(uuid4())
                _record_dummy_decision(
                    conn, inc_id, dec_dep, init_route, action={"name": "restart_dependency", "arguments": {}}
                )
                a_dep = str(uuid4())
                env_dep = _envelope(
                    a_dep,
                    inc_id,
                    lease.lease_id,
                    {"name": "restart_dependency", "arguments": {}},
                    route=init_route,
                    decision_id=dec_dep,
                )
                ctrl.record_action_intent(env_dep, intended_effect="mutation", charge_attempt=True)
                st_d, r_d = worker.dispatch(env_dep)
                assert st_d == 200 and r_d.phase == "UNKNOWN"
                assert worker.get_control().state == "RECOVERY_REQUIRED"
    finally:
        conn.close()


def test_stop_vs_finalize_race_reserve_exhaustion_and_concurrent_fault(tmp_path):
    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab))
        ctrl = ControllerStore(conn)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                with RunnerClient(sock, token=CREDS.operator_token) as operator:
                    with RunnerClient(sock, token=CREDS.stop_relay_token) as relay:
                        lease = worker.acquire_lease(
                            LeaseAcquireRequest(
                                protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                            )
                        )
                        # S46: Operator fault forbidden while incident and lease exist -> 409 INVALID_STATE.
                        with pytest.raises(RunnerProtocolError) as exc_flt:
                            operator.operator_fault(
                                FaultRequest(
                                    protocol_version="2.3",
                                    operation_id=str(uuid4()),
                                    expected_generation=1,
                                    expected_route=init_route,
                                    scenario="config",
                                )
                            )
                        assert exc_flt.value.status_code == 409

                        # Advance to VERIFYING_ACTIVE with passing active verification.
                        v = StoreReader(conn).get_incident(inc_id).version
                        for nxt, sat in (
                            ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
                            ("VERIFYING_ACTIVE", frozenset({"monitor_indicates_self_recovery"})),
                        ):
                            v = ctrl.transition_incident(
                                inc_id,
                                nxt,  # type: ignore[arg-type]
                                expected_version=v,
                                satisfied=sat,
                                recovery_mode="self" if nxt == "VERIFYING_ACTIVE" else None,
                            ).version

                        a_va = str(uuid4())
                        env_va = _envelope(
                            a_va, inc_id, lease.lease_id, {"name": "verify_active", "arguments": {}}, route=init_route
                        )
                        ctrl.record_action_intent(env_va)
                        _, rec_va = worker.dispatch(env_va)
                        assert rec_va.verification is not None and rec_va.verification.passed

                        # S45: Simulate exhausted normal_ops (=17) -> promote_candidate blocked (409 BUDGET_EXCEEDED).
                        conn.execute(
                            "UPDATE broker_counters SET normal_ops = 17 WHERE incident_id = ?", (inc_id,)
                        )
                        conn.commit()
                        a_pr = str(uuid4())
                        env_pr = _envelope(
                            a_pr,
                            inc_id,
                            lease.lease_id,
                            {"name": "promote_candidate", "arguments": {"candidate_id": str(uuid4()), "verification_id": str(uuid4())}},
                            route=init_route,
                        )
                        ctrl.record_action_intent(env_pr, intended_effect="mutation")
                        with pytest.raises(RunnerProtocolError) as exc_bud:
                            worker.dispatch(env_pr)
                        assert exc_bud.value.status_code == 409 and exc_bud.value.error.error.code == "BUDGET_EXCEEDED"

                        # S32: STOP wins gate before finalize_resolution -> cannot commit RESOLVED!
                        st_s, snap_s = relay.stop(StopRequest(protocol_version="2.3"))
                        assert st_s == 202 and snap_s.state == "STOPPING" and snap_s.generation == 2

                        a_fin = str(uuid4())
                        env_fin = _envelope(
                            a_fin,
                            inc_id,
                            lease.lease_id,
                            {
                                "name": "finalize_resolution",
                                "arguments": {
                                    "verification_id": rec_va.verification.verification_id,
                                    "outcome": "self_recovered",
                                    "expected_incident_version": v,
                                },
                            },
                            route=init_route,
                            generation=1,
                        )
                        ctrl.record_action_intent(env_fin, intended_effect="finalize")
                        with pytest.raises(RunnerProtocolError) as exc_fin:
                            worker.dispatch(env_fin)
                        assert exc_fin.value.status_code == 409 and exc_fin.value.error.error.code == "STALE_GENERATION"
                        assert StoreReader(conn).get_incident(inc_id).state == "VERIFYING_ACTIVE"

                        # Reconcile STOP & ACK cleanly; operator cannot reset until idle, worker can cancel.
                        closed = worker.close_incident(
                            inc_id,
                            CloseRequest(
                                protocol_version="2.3",
                                expected_incident_version=v,
                                generation=2,
                                lease_id=lease.lease_id,
                                terminal_state="CANCELLED",
                                outcome="cancelled",
                            ),
                        )
                        assert closed.state == "CANCELLED"
                        ack = BrokerStore(conn).ack_stop(expected_generation=2)
                        assert ack.state == "STOPPED"
    finally:
        conn.close()


def test_broker_admission_rejects_forbidden_state_unbound_decision_and_unverified_rollback(tmp_path):
    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab))
        ctrl = ControllerStore(conn)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                dec_kg = str(uuid4())
                _record_dummy_decision(conn, inc_id, dec_kg, init_route)

                # 1. Forbidden state: create_candidate in DETECTED rejected by broker admission (409 INVALID_STATE).
                e_early = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    route=init_route,
                    decision_id=dec_kg,
                )
                ctrl.record_action_intent(e_early, intended_effect="mutation", charge_attempt=True)
                with pytest.raises(RunnerProtocolError) as exc_early:
                    worker.dispatch(e_early)
                assert exc_early.value.status_code == 409 and exc_early.value.error.error.code == "INVALID_STATE"
                assert lab.recreated == []

                # Transition to INVESTIGATING -> PLANNING -> EXECUTING.
                v = StoreReader(conn).get_incident(inc_id).version
                for nxt, sat in (
                    ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
                    ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                    ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                ):
                    v = ctrl.transition_incident(
                        inc_id, nxt, expected_version=v, satisfied=sat  # type: ignore[arg-type]
                    ).version

                # 2. restart_dependency without persisted dependency-down probe -> rejected 409 INVALID_STATE.
                dec_dep = str(uuid4())
                _record_dummy_decision(
                    conn, inc_id, dec_dep, init_route, action={"name": "restart_dependency", "arguments": {}}
                )
                e_dep_no_probe = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "restart_dependency", "arguments": {}},
                    route=init_route,
                    decision_id=dec_dep,
                )
                ctrl.record_action_intent(e_dep_no_probe, intended_effect="mutation", charge_attempt=True)
                with pytest.raises(RunnerProtocolError) as exc_dep:
                    worker.dispatch(e_dep_no_probe)
                assert exc_dep.value.status_code == 409 and exc_dep.value.error.error.code == "INVALID_STATE"

                # 3. Decision mismatch & missing route evidence rejected in EXECUTING.
                dec_wrong_act = str(uuid4())
                _record_dummy_decision(
                    conn, inc_id, dec_wrong_act, init_route, action={"name": "get_health", "arguments": {}}
                )
                e_wrong_dec = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    route=init_route,
                    decision_id=dec_wrong_act,
                )
                ctrl.record_action_intent(e_wrong_dec, intended_effect="mutation")
                with pytest.raises(RunnerProtocolError) as exc_wd:
                    worker.dispatch(e_wrong_dec)
                assert exc_wd.value.status_code == 409 and exc_wd.value.error.error.code == "INVALID_STATE"

                dec_no_route_ev = str(uuid4())
                _record_dummy_decision(
                    conn, inc_id, dec_no_route_ev, init_route, with_route_evidence=False
                )
                e_no_rev = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    route=init_route,
                    decision_id=dec_no_route_ev,
                )
                ctrl.record_action_intent(e_no_rev, intended_effect="mutation")
                with pytest.raises(RunnerProtocolError) as exc_nr:
                    worker.dispatch(e_no_rev)
                assert exc_nr.value.status_code == 409 and exc_nr.value.error.error.code == "INVALID_STATE"

                # Reset attempt_count for clean candidate lifecycle (the rejected attempts never entered broker_receipts).
                conn.execute("UPDATE incidents SET attempt_count = 0 WHERE id = ?", (inc_id,))
                conn.commit()

                # Valid create_candidate in EXECUTING.
                e_cc = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    route=init_route,
                    decision_id=dec_kg,
                )
                ctrl.record_action_intent(e_cc, intended_effect="mutation", charge_attempt=True)
                _, r_cc = worker.dispatch(e_cc)
                assert r_cc.phase == "FINISHED" and r_cc.result.candidate is not None
                cand_id = r_cc.result.candidate.candidate_id

                # verify_candidate in EXECUTING forbidden -> 409 INVALID_STATE.
                e_vc_early = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "verify_candidate", "arguments": {"candidate_id": cand_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_vc_early)
                with pytest.raises(RunnerProtocolError) as exc_vce:
                    worker.dispatch(e_vc_early)
                assert exc_vce.value.status_code == 409 and exc_vce.value.error.error.code == "INVALID_STATE"

                # Transition to VERIFYING_CANDIDATE and verify candidate.
                v = ctrl.transition_incident(
                    inc_id,
                    "VERIFYING_CANDIDATE",
                    expected_version=v,
                    satisfied=frozenset({"candidate_prepared"}),
                    candidate_id=cand_id,
                    recovery_mode="candidate",
                ).version
                e_vc = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "verify_candidate", "arguments": {"candidate_id": cand_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_vc)
                _, r_vc = worker.dispatch(e_vc)
                assert r_vc.verification is not None and r_vc.verification.passed
                ver_id = r_vc.verification.verification_id

                # promote_candidate in VERIFYING_CANDIDATE forbidden -> 409 INVALID_STATE.
                e_pr_early = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "promote_candidate", "arguments": {"candidate_id": cand_id, "verification_id": ver_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_pr_early, intended_effect="mutation")
                with pytest.raises(RunnerProtocolError) as exc_pe:
                    worker.dispatch(e_pr_early)
                assert exc_pe.value.status_code == 409 and exc_pe.value.error.error.code == "INVALID_STATE"

                # Promote cleanly in PROMOTING.
                v = ctrl.transition_incident(
                    inc_id,
                    "PROMOTING",
                    expected_version=v,
                    satisfied=frozenset({"bound_verification_and_reserve"}),
                ).version
                e_pr = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "promote_candidate", "arguments": {"candidate_id": cand_id, "verification_id": ver_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_pr, intended_effect="mutation")
                _, r_pr = worker.dispatch(e_pr)
                assert r_pr.phase == "FINISHED" and r_pr.result.observed_route is not None
                promoted_route = r_pr.result.observed_route

                # Transitioning PROMOTING -> ROLLING_BACK without persisted failure MUST be rejected!
                with pytest.raises(InvalidStateError):
                    ctrl.transition_incident(
                        inc_id,
                        "ROLLING_BACK",
                        expected_version=v,
                        satisfied=frozenset({"applied_promotion_failed_validation"}),
                    )

                # Transition to VERIFYING_ACTIVE, then test rollback_slot rejected before active failure exists.
                v = ctrl.transition_incident(
                    inc_id,
                    "VERIFYING_ACTIVE",
                    expected_version=v,
                    satisfied=frozenset({"verified_route_update"}),
                ).version
                with pytest.raises(InvalidStateError):
                    ctrl.transition_incident(
                        inc_id,
                        "ROLLING_BACK",
                        expected_version=v,
                        satisfied=frozenset({"candidate_verification_failed_known_route"}),
                    )

                # Controlled TEST fixture: active verifier genuinely fails -> persists real failed VerificationReceipt.
                lab.verifier_passed = False
                e_va_fail = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "verify_active", "arguments": {}},
                    route=promoted_route,
                )
                ctrl.record_action_intent(e_va_fail)
                _, r_va_fail = worker.dispatch(e_va_fail)
                assert r_va_fail.phase == "FINISHED" and r_va_fail.result.status == "FAILED"
                assert r_va_fail.verification is not None and not r_va_fail.verification.passed

                # Now VERIFYING_ACTIVE -> ROLLING_BACK succeeds and rollback_slot executes cleanly.
                v = ctrl.transition_incident(
                    inc_id,
                    "ROLLING_BACK",
                    expected_version=v,
                    satisfied=frozenset({"candidate_verification_failed_known_route"}),
                ).version
                e_rb = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "rollback_slot", "arguments": {"promotion_action_id": e_pr.action_id}},
                    route=promoted_route,
                )
                ctrl.record_action_intent(e_rb, intended_effect="mutation")
                _, r_rb = worker.dispatch(e_rb)
                assert r_rb.phase == "FINISHED" and r_rb.result.effect == "applied"
                rb_route = r_rb.result.observed_route
                assert rb_route is not None and rb_route.slot == "A" and rb_route.route_epoch == 3
    finally:
        conn.close()


def test_lease_expiry_and_stale_generation_rejected_over_ipc(tmp_path):
    """S13 / S30: expired lease cannot be renewed or dispatch; stale generation rejected across lease/dispatch/close."""
    import time
    from opsguardian.domain.broker import LeaseHeartbeatRequest

    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab), lease_seconds=1)
        ctrl = ControllerStore(conn)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with (
                RunnerClient(sock, token=CREDS.worker_token) as worker,
                RunnerClient(sock, token=CREDS.stop_relay_token) as relay,
            ):
                l1 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                time.sleep(1.15)
                # Expired lease cannot be renewed via IPC -> 409 LEASE_LOST.
                with pytest.raises(RunnerProtocolError) as exc_hb:
                    worker.heartbeat_lease(
                        LeaseHeartbeatRequest(
                            protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                        )
                    )
                assert exc_hb.value.status_code == 409 and exc_hb.value.error.error.code == "LEASE_LOST"

                # Dispatch with expired lease rejected -> 409 LEASE_LOST.
                v = StoreReader(conn).get_incident(inc_id).version
                v = ctrl.transition_incident(
                    inc_id, "INVESTIGATING", expected_version=v, satisfied=frozenset({"durable_trigger_and_lease"})
                ).version
                dec_h = str(uuid4())
                _record_dummy_decision(
                    conn, inc_id, dec_h, init_route, action={"name": "get_health", "arguments": {}}
                )
                e_exp = _envelope(
                    str(uuid4()),
                    inc_id,
                    l1.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                    decision_id=dec_h,
                )
                ctrl.record_action_intent(e_exp)
                with pytest.raises(RunnerProtocolError) as exc_disp:
                    worker.dispatch(e_exp)
                assert exc_disp.value.status_code == 409 and exc_disp.value.error.error.code == "LEASE_LOST"

                controller_read = _envelope(
                    str(uuid4()), inc_id, l1.lease_id,
                    {"name": "inspect_health", "arguments": {}}, route=init_route,
                )
                ctrl.record_action_intent(controller_read)
                with pytest.raises(RunnerProtocolError) as expired_controller_read:
                    worker.dispatch(controller_read)
                assert expired_controller_read.value.error.error.code == "LEASE_LOST"

                # Release expired lease and STOP -> generation advances 1 -> 2.
                st_s, snap_s = relay.stop(StopRequest(protocol_version="2.3"))
                assert st_s == 202 and snap_s.generation == 2

                with pytest.raises(RunnerProtocolError) as stale_controller_read:
                    worker.dispatch(controller_read)
                assert stale_controller_read.value.error.error.code == "STALE_GENERATION"

                # Stale generation 1 rejected on heartbeat, acquire, and close -> 409 STALE_GENERATION.
                with pytest.raises(RunnerProtocolError) as exc_shb:
                    worker.heartbeat_lease(
                        LeaseHeartbeatRequest(
                            protocol_version="2.3", incident_id=inc_id, lease_id=l1.lease_id, generation=1
                        )
                    )
                assert exc_shb.value.status_code == 409 and exc_shb.value.error.error.code == "STALE_GENERATION"

                with pytest.raises(RunnerProtocolError) as exc_sacq:
                    worker.acquire_lease(
                        LeaseAcquireRequest(
                            protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                        )
                    )
                assert exc_sacq.value.status_code == 409
                assert exc_sacq.value.error.error.code in ("INVALID_STATE", "STALE_GENERATION")

                with pytest.raises(RunnerProtocolError) as exc_scls:
                    worker.close_incident(
                        inc_id,
                        CloseRequest(
                            protocol_version="2.3",
                            expected_incident_version=v,
                            generation=1,
                            lease_id=l1.lease_id,
                            terminal_state="CANCELLED",
                            outcome="cancelled",
                        ),
                    )
                assert exc_scls.value.status_code == 409 and exc_scls.value.error.error.code == "STALE_GENERATION"
    finally:
        conn.close()


def test_concurrent_stop_vs_finalize_resolution_races(tmp_path):
    """S32: barrier-synchronized concurrent races prove both STOP-wins and finalization-wins linearization."""
    import threading

    for winner in ("stop", "finalize"):
        case_dir = tmp_path / winner
        cfg = _make_config(case_dir)
        init_route = RouteRef(
            target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
        )
        conn, inc_id = _setup_db_and_incident(cfg, init_route)
        try:
            lab = _FakeLabOps(cfg, init_route)
            entered_gate = threading.Event()
            release_winner = threading.Event()

            class _BarrierBrokerService(BrokerProtocolService):
                def stop(self, req: StopRequest):
                    if winner == "stop":
                        with self._gate:
                            entered_gate.set()
                            assert release_winner.wait(timeout=5.0)
                            return super().stop(req)
                    assert entered_gate.wait(timeout=5.0)
                    release_winner.set()
                    return super().stop(req)

                def dispatch(self, envelope: ActionEnvelope, *, safety: bool = False):
                    if envelope.operation.name == "finalize_resolution":
                        if winner == "finalize":
                            with self._gate:
                                entered_gate.set()
                                assert release_winner.wait(timeout=5.0)
                                return super().dispatch(envelope, safety=safety)
                        assert entered_gate.wait(timeout=5.0)
                        release_winner.set()
                    return super().dispatch(envelope, safety=safety)

            svc = _BarrierBrokerService(conn, executor=BrokerExecutor(conn, cfg, lab))
            ctrl = ControllerStore(conn)
            sock = case_dir / "run" / "broker.sock"
            with UdsBrokerServer(sock, svc, CREDS):
                with (
                    RunnerClient(sock, token=CREDS.worker_token) as worker,
                    RunnerClient(sock, token=CREDS.stop_relay_token) as relay,
                ):
                    lease = worker.acquire_lease(
                        LeaseAcquireRequest(
                            protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                        )
                    )
                    v = StoreReader(conn).get_incident(inc_id).version
                    for nxt, sat in (
                        ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
                        ("VERIFYING_ACTIVE", frozenset({"monitor_indicates_self_recovery"})),
                    ):
                        v = ctrl.transition_incident(
                            inc_id,
                            nxt,  # type: ignore[arg-type]
                            expected_version=v,
                            satisfied=sat,
                            recovery_mode="self" if nxt == "VERIFYING_ACTIVE" else None,
                        ).version

                    e_va = _envelope(
                        str(uuid4()), inc_id, lease.lease_id, {"name": "verify_active", "arguments": {}}, route=init_route
                    )
                    ctrl.record_action_intent(e_va)
                    _, r_va = worker.dispatch(e_va)
                    assert r_va.verification is not None and r_va.verification.passed

                    e_fin = _envelope(
                        str(uuid4()),
                        inc_id,
                        lease.lease_id,
                        {
                            "name": "finalize_resolution",
                            "arguments": {
                                "verification_id": r_va.verification.verification_id,
                                "outcome": "self_recovered",
                                "expected_incident_version": v,
                            },
                        },
                        route=init_route,
                        generation=1,
                    )
                    ctrl.record_action_intent(e_fin, intended_effect="finalize")

                    results: dict[str, Any] = {}

                    def _run_stop() -> None:
                        try:
                            results["stop"] = relay.stop(StopRequest(protocol_version="2.3"))
                        except Exception as exc:  # pragma: no cover
                            results["stop_exc"] = exc

                    def _run_finalize() -> None:
                        try:
                            results["fin"] = worker.dispatch(e_fin)
                        except Exception as exc:
                            results["fin_exc"] = exc

                    t_stop = threading.Thread(target=_run_stop, daemon=True)
                    t_fin = threading.Thread(target=_run_finalize, daemon=True)
                    t_stop.start()
                    t_fin.start()
                    t_stop.join(timeout=6.0)
                    t_fin.join(timeout=6.0)
                    assert not t_stop.is_alive() and not t_fin.is_alive()

                    st_stop, snap_stop = results["stop"]
                    assert st_stop == 202 and snap_stop.state == "STOPPING" and snap_stop.generation == 2

                    if winner == "stop":
                        assert "fin_exc" in results
                        fin_exc = results["fin_exc"]
                        assert isinstance(fin_exc, RunnerProtocolError)
                        assert fin_exc.status_code == 409 and fin_exc.error.error.code == "STALE_GENERATION"
                        assert StoreReader(conn).get_incident(inc_id).state == "VERIFYING_ACTIVE"
                    else:
                        st_fin, rec_fin = results["fin"]
                        assert st_fin == 200 and rec_fin.phase == "FINISHED" and rec_fin.result.status == "OK"
                        inc_final = StoreReader(conn).get_incident(inc_id)
                        assert inc_final.state == "RESOLVED" and inc_final.outcome == "self_recovered"
                        assert StoreReader(conn).get_lease() is None
        finally:
            conn.close()


def test_s19_s20_heartbeat_and_stop_bypass_saturated_dispatch_pool(tmp_path, monkeypatch):
    """Renew the running lease and fence it over UDS with all ordinary worker capacity occupied."""
    import threading

    import anyio
    from opsguardian.domain.broker import LeaseHeartbeatRequest
    from runner.ipc import server

    create_app = server.create_broker_app

    def create_constrained_app(service, credentials):
        app = create_app(service, credentials)

        @app.middleware("http")
        async def constrain_default_pool(request, call_next):
            anyio.to_thread.current_default_thread_limiter().total_tokens = 1
            return await call_next(request)

        return app

    monkeypatch.setattr(server, "create_broker_app", create_constrained_app)

    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        in_verifier = threading.Event()
        release_verifier = threading.Event()

        class _SlowVerifyLab(_FakeLabOps):
            def run_verifier(self, *, subject, slot=None, expected_route=None):
                if subject == "candidate":
                    in_verifier.set()
                    assert release_verifier.wait(timeout=5.0)
                return super().run_verifier(subject=subject, slot=slot, expected_route=expected_route)

        lab = _SlowVerifyLab(cfg, init_route)
        svc = BrokerProtocolService(conn, executor=BrokerExecutor(conn, cfg, lab))
        ctrl = ControllerStore(conn)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with (
                RunnerClient(sock, token=CREDS.worker_token, timeout_s=10.0) as worker,
                RunnerClient(sock, token=CREDS.stop_relay_token, timeout_s=1.0) as relay,
            ):
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                dec_kg = str(uuid4())
                _record_dummy_decision(conn, inc_id, dec_kg, init_route)
                v = StoreReader(conn).get_incident(inc_id).version
                for nxt, sat in (
                    ("INVESTIGATING", frozenset({"durable_trigger_and_lease"})),
                    ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                    ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                ):
                    v = ctrl.transition_incident(
                        inc_id, nxt, expected_version=v, satisfied=sat  # type: ignore[arg-type]
                    ).version
                e_cc = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    route=init_route,
                    decision_id=dec_kg,
                )
                ctrl.record_action_intent(e_cc, intended_effect="mutation", charge_attempt=True)
                _, r_cc = worker.dispatch(e_cc)
                cand_id = r_cc.result.candidate.candidate_id  # type: ignore[union-attr]
                v = ctrl.transition_incident(
                    inc_id,
                    "VERIFYING_CANDIDATE",
                    expected_version=v,
                    satisfied=frozenset({"candidate_prepared"}),
                    candidate_id=cand_id,
                    recovery_mode="candidate",
                ).version

                # Launch slow verify_candidate in background thread; verify STOP completes BEFORE it finishes!
                e_vc = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "verify_candidate", "arguments": {"candidate_id": cand_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_vc)
                vc_out: dict[str, Any] = {}

                def _run_vc() -> None:
                    vc_out["res"] = worker.dispatch(e_vc)

                t_vc = threading.Thread(target=_run_vc, daemon=True)
                t_vc.start()
                assert in_verifier.wait(timeout=5.0)
                try:
                    with RunnerClient(sock, token=CREDS.worker_token, timeout_s=1.0) as heartbeat:
                        req = LeaseHeartbeatRequest(
                            protocol_version="2.3", incident_id=inc_id, lease_id=lease.lease_id, generation=1
                        )
                        renewed = heartbeat.heartbeat_lease(req)
                        assert renewed.expires_at > lease.expires_at
                        assert StoreReader(conn).get_lease("orders-lab").expires_at == renewed.expires_at
                        st_stop, snap_stop = relay.stop(StopRequest(protocol_version="2.3"))
                        assert st_stop == 202 and snap_stop.state == "STOPPING" and snap_stop.generation == 2
                        with pytest.raises(RunnerProtocolError) as late:
                            heartbeat.heartbeat_lease(req)
                        assert late.value.error.error.code == "STALE_GENERATION"
                        assert t_vc.is_alive()
                finally:
                    release_verifier.set()
                    t_vc.join(timeout=5.0)
                assert vc_out["res"][0] == 200
    finally:
        conn.close()


def test_adr0007_replacement_guards_and_foreign_decision_rejected(tmp_path):
    """Verify ADR 0007 replacement requires discard + fresh evidence, and foreign decision_id is denied."""
    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab", slot="A", revision_id=BASELINE_ARTIFACT.revision_id, slot_epoch=1, route_epoch=1
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        ex = BrokerExecutor(
            conn,
            cfg,
            lab,
            crash_hooks=CrashWindowHooks(fail_before_pointer_write=True),
            allow_crash_hooks=True,
        )
        svc = BrokerProtocolService(conn, executor=ex)
        ctrl = ControllerStore(conn)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with RunnerClient(sock, token=CREDS.worker_token) as worker:
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )
                cand_id, ver_id, v = _prepare_verified_candidate(
                    conn, inc_id, lease.lease_id, worker, init_route, transition_to_promoting=True
                )
                env_p = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "promote_candidate", "arguments": {"candidate_id": cand_id, "verification_id": ver_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(env_p, intended_effect="mutation")
                _, r_fail = worker.dispatch(env_p)
                assert r_fail.phase == "FINISHED" and r_fail.result.status == "FAILED" and r_fail.result.effect == "none"

                # Discard candidate, transition PROMOTING -> INVESTIGATING under ADR 0007.
                e_disc = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "discard_candidate", "arguments": {"candidate_id": cand_id}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_disc, intended_effect="mutation")
                worker.dispatch(e_disc)

                from opsguardian.domain.transitions import PromotionRetry

                lease_row = StoreReader(conn).get_lease("orders-lab")
                assert lease_row is not None
                retry_proof = PromotionRetry(
                    promotion=r_fail,
                    promotion_intent=env_p,
                    discarded_candidate_id=cand_id,
                    base_route=init_route,
                    observed_route=init_route,
                    discard_succeeded=True,
                    fenced=False,
                    remaining_normal_ops=10,
                )
                v = ctrl.transition_incident(
                    inc_id,
                    "INVESTIGATING",
                    expected_version=v,
                    satisfied=frozenset(),
                    promotion_retry=(lease_row, worker.get_control(), retry_proof, T0),
                    clear_candidate=True,
                ).version
                for nxt, sat in (
                    ("PLANNING", frozenset({"valid_mutation_with_evidence"})),
                    ("EXECUTING", frozenset({"policy_intent_and_lease"})),
                ):
                    v = ctrl.transition_incident(
                        inc_id, nxt, expected_version=v, satisfied=sat  # type: ignore[arg-type]
                    ).version

                # Decision citing ONLY stale evidence from before failed promotion -> ADR 0007 denies replacement!
                stale_ev_id = StoreReader(conn).get_incident(inc_id).trigger_evidence_id
                from opsguardian.domain.context import Decision
                from opsguardian.domain.records import UsageReservation

                sess_id = conn.execute("SELECT session_id FROM usage_budget LIMIT 1").fetchone()["session_id"]
                res_id = str(uuid4())
                ctrl.reserve_model_budget(
                    UsageReservation(
                        reservation_id=res_id,
                        session_id=sess_id,
                        incident_id=inc_id,
                        requested_at=T0,
                        max_input_tokens=100,
                        max_output_tokens=100,
                        reserved_microusd=0,
                    )
                )
                stale_dec_id = str(uuid4())
                ctrl.record_decision(
                    Decision(
                        decision_id=stale_dec_id,
                        incident_id=inc_id,
                        model_id="test-model",
                        prompt_version="1",
                        created_at=T0,
                        duration_ms=5,
                        hypothesis="retry with stale evidence",
                        evidence_ids=[stale_ev_id],
                        uncertainty="low",
                        action={"name": "stage_known_good", "arguments": {}},
                        expected_result="should be rejected",
                    ),
                    reservation_id=res_id,
                )
                e_stale_rep = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    route=init_route,
                    decision_id=stale_dec_id,
                )
                ctrl.record_action_intent(e_stale_rep, intended_effect="mutation", charge_attempt=True)
                with pytest.raises(RunnerProtocolError) as exc_stale_rep:
                    worker.dispatch(e_stale_rep)
                assert exc_stale_rep.value.status_code == 409 and exc_stale_rep.value.error.error.code == "INVALID_STATE"

                # Adding fresh evidence after failed promotion allows replacement candidate creation!
                fresh_dec_id = str(uuid4())
                _record_dummy_decision(conn, inc_id, fresh_dec_id, init_route)
                e_fresh_rep = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "create_candidate", "arguments": {"strategy": {"kind": "known_good"}}},
                    route=init_route,
                    decision_id=fresh_dec_id,
                )
                ctrl.record_action_intent(e_fresh_rep, intended_effect="mutation", charge_attempt=True)
                st_ok, r_ok = worker.dispatch(e_fresh_rep)
                assert st_ok == 200 and r_ok.phase == "FINISHED" and r_ok.result.candidate is not None
    finally:
        conn.close()


def test_adr0008_controller_diagnostics_authority_bounds_and_counter_cap(tmp_path: Path) -> None:
    import concurrent.futures
    from opsguardian.store.errors import BudgetExceededError

    cfg = _make_config(tmp_path)
    init_route = RouteRef(
        target_id="orders-lab",
        slot="A",
        revision_id=BASELINE_ARTIFACT.revision_id,
        slot_epoch=1,
        route_epoch=1,
    )
    conn, inc_id = _setup_db_and_incident(cfg, init_route)
    try:
        lab = _FakeLabOps(cfg, init_route)
        lab.sample_logs = "ERROR sk-secret99887766 API_KEY=topsecret\n"
        svc = BrokerProtocolService(
            conn, executor=BrokerExecutor(conn, cfg, lab), allow_test_executor=True
        )
        ctrl = ControllerStore(conn)
        sock = tmp_path / "run" / "broker.sock"
        with UdsBrokerServer(sock, svc, CREDS):
            with (
                RunnerClient(sock, token=CREDS.worker_token) as worker,
                RunnerClient(sock, token=CREDS.operator_token) as operator,
                RunnerClient(sock, token=CREDS.stop_relay_token) as relay,
            ):
                lease = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc_id, target_id="orders-lab", generation=1
                    )
                )

                # 1. Wrong state (DETECTED) rejects missing-decision inspect_health.
                e_detected = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_detected, intended_effect="none")
                with pytest.raises(RunnerProtocolError) as exc_det:
                    worker.dispatch(e_detected)
                assert exc_det.value.status_code == 409 and exc_det.value.error.error.code == "INVALID_STATE"

                # Transition DETECTED -> INVESTIGATING.
                v = StoreReader(conn).get_incident(inc_id).version
                ctrl.transition_incident(
                    inc_id,
                    "INVESTIGATING",
                    expected_version=v,
                    satisfied=frozenset({"durable_trigger_and_lease"}),
                )

                # 2. All 5 allowed controller diagnostics without decision_id succeed, redact secrets, and preserve replay.
                for op in (
                    {"name": "inspect_health", "arguments": {}},
                    {"name": "inspect_revision", "arguments": {}},
                    {"name": "inspect_diff", "arguments": {}},
                    {"name": "inspect_dependency", "arguments": {}},
                    {"name": "inspect_logs", "arguments": {"component": "app", "lines": 25}},
                ):
                    env_ok = _envelope(
                        str(uuid4()),
                        inc_id,
                        lease.lease_id,
                        op,
                        route=init_route,
                    )
                    ctrl.record_action_intent(env_ok, intended_effect="none")
                    st_d, rec_d = worker.dispatch(env_ok)
                    assert st_d == 200 and isinstance(rec_d, Receipt) and rec_d.phase == "FINISHED"
                    assert rec_d.result is not None and rec_d.result.status == "OK"
                    assert "sk-secret99887766" not in rec_d.result.result_summary
                    assert "topsecret" not in rec_d.result.result_summary
                    # Duplicate action_id same digest replays recorded receipt without double charging.
                    st_dup, rec_dup = worker.dispatch(env_ok)
                    assert st_dup == 200 and rec_dup == rec_d

                # Different digest on same action_id -> 409 INTENT_CONFLICT.
                bad_dup_payload = {
                    "protocol_version": "2.3",
                    "action_id": env_ok.action_id,
                    "incident_id": inc_id,
                    "target_id": "orders-lab",
                    "lease_id": lease.lease_id,
                    "generation": 1,
                    "expected_route": init_route.model_dump(mode="json"),
                    "deadline_at": T_FUTURE,
                    "policy_version": "1",
                    "operation": {"name": "inspect_health", "arguments": {}},
                }
                bad_dup = ActionEnvelope.model_validate(
                    bad_dup_payload | {"intent_sha256": canonical_sha256(bad_dup_payload)}
                )
                with pytest.raises(RunnerProtocolError) as exc_dup:
                    worker.dispatch(bad_dup)
                assert exc_dup.value.status_code == 409 and exc_dup.value.error.error.code == "INTENT_CONFLICT"

                # 3. Valid bound decision on inspect_source & inspect_health succeeds; invalid decision NEVER falls back!
                dec_src = str(uuid4())
                _record_dummy_decision(
                    conn, inc_id, dec_src, init_route, action={"name": "read_source", "arguments": {"file": "config"}}
                )
                e_src = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "inspect_source", "arguments": {"file": "config"}},
                    route=init_route,
                    decision_id=dec_src,
                )
                ctrl.record_action_intent(e_src, intended_effect="none")
                st_src, rec_src = worker.dispatch(e_src)
                assert st_src == 200 and rec_src.phase == "FINISHED"

                # Invalid supplied decision_id (wrong operation) on inspect_health must reject, never fall back.
                e_bad_dec = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                    decision_id=dec_src,
                )
                ctrl.record_action_intent(e_bad_dec, intended_effect="none")
                with pytest.raises(RunnerProtocolError) as exc_bad_dec:
                    worker.dispatch(e_bad_dec)
                assert exc_bad_dec.value.status_code == 409 and exc_bad_dec.value.error.error.code == "INVALID_STATE"

                # 4. Wrong role, unrecorded intent, wrong route, expired deadline, stale generation.
                with pytest.raises(RunnerProtocolError) as exc_role:
                    operator.dispatch(e_detected)
                assert exc_role.value.status_code == 403 and exc_role.value.error.error.code == "NOT_ALLOWED"
                with pytest.raises(RunnerProtocolError) as exc_role2:
                    relay.dispatch(e_detected)
                assert exc_role2.value.status_code == 403 and exc_role2.value.error.error.code == "NOT_ALLOWED"

                e_unrecorded = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                )
                with pytest.raises(RunnerProtocolError) as exc_unrec:
                    worker.dispatch(e_unrecorded)
                assert exc_unrec.value.status_code == 409 and exc_unrec.value.error.error.code == "INVALID_STATE"

                wrong_route = RouteRef(
                    target_id="orders-lab",
                    slot="B",
                    revision_id=BASELINE_ARTIFACT.revision_id,
                    slot_epoch=1,
                    route_epoch=99,
                )
                e_route = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=wrong_route,
                )
                ctrl.record_action_intent(e_route, intended_effect="none")
                with pytest.raises(RunnerProtocolError) as exc_rt:
                    worker.dispatch(e_route)
                assert exc_rt.value.status_code == 409 and exc_rt.value.error.error.code == "ROUTE_CONFLICT"

                e_past = _envelope(
                    str(uuid4()),
                    inc_id,
                    lease.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                    deadline="2020-01-01T00:00:00.000Z",
                )
                ctrl.record_action_intent(e_past, intended_effect="none")
                with pytest.raises(RunnerProtocolError) as exc_dl:
                    worker.dispatch(e_past)
                assert exc_dl.value.status_code == 409 and exc_dl.value.error.error.code == "DEADLINE"

                # 5. Count 0 and forged intent / concurrent reuse / exact 19->20->21 cap checks.
                # Note: e_detected/e_route/e_past incremented controller_op_count without broker admission; reset counters cleanly on a fresh incident for exact 0/19/20/21 proof.
                with svc._gate:
                    conn.execute("DELETE FROM leases WHERE incident_id = ?", (inc_id,))
                    conn.execute(
                        "UPDATE incidents SET state = 'ESCALATED', terminal_at = ?, outcome = 'escalated', lease_id = NULL WHERE id = ?",
                        (T0, inc_id),
                    )
                    conn.execute("UPDATE monitor_episodes SET active_incident_id = NULL, suppressed = 0, failure_streak = 0 WHERE target_id = 'orders-lab'")
                    conn.commit()

                inc2_id = str(uuid4())
                trig2 = Evidence(
                    id=str(uuid4()),
                    incident_id=inc2_id,
                    kind="readiness",
                    source_id="monitor",
                    observed_at=T0,
                    route=init_route,
                    trust_label="TRUSTED_OBSERVATION",
                    excerpt="503",
                    sha256=canonical_sha256("503"),
                    truncated=False,
                    redaction_count=0,
                )
                for k in range(3):
                    ctrl.record_monitor_sample(
                        MonitorSample(
                            sample_id=str(uuid4()),
                            target_id="orders-lab",
                            generation=1,
                            observed_at=T0,
                            route=init_route,
                            process_ok=True,
                            ready_ok=False,
                            functional_ok=False,
                        ),
                        trigger_evidence=trig2 if k == 2 else None,
                        incident_id=inc2_id,
                        fingerprint="b" * 64,
                        deadline_at=T_FUTURE,
                    )
                lease2 = worker.acquire_lease(
                    LeaseAcquireRequest(
                        protocol_version="2.3", incident_id=inc2_id, target_id="orders-lab", generation=1
                    )
                )
                ctrl.transition_incident(
                    inc2_id,
                    "INVESTIGATING",
                    expected_version=0,
                    satisfied=frozenset({"durable_trigger_and_lease"}),
                )

                # Count 0 forged actions row (bypassing controller_op_count increment) rejected by broker.
                e_zero = _envelope(
                    str(uuid4()),
                    inc2_id,
                    lease2.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                )
                with svc._gate:
                    conn.execute(
                        """
                        INSERT INTO actions (
                            action_id, incident_id, decision_id, operation, envelope_json,
                            intent_sha256, phase, intended_effect, expected_route_json,
                            created_at, updated_at
                        ) VALUES (?, ?, NULL, 'inspect_health', ?, ?, 'INTENT_RECORDED', 'none', ?, ?, ?)
                        """,
                        (
                            e_zero.action_id,
                            inc2_id,
                            e_zero.wire_bytes().decode("utf-8"),
                            e_zero.intent_sha256,
                            init_route.wire_bytes().decode("utf-8"),
                            T0,
                            T0,
                        ),
                    )
                    conn.commit()
                with pytest.raises(RunnerProtocolError) as exc_zero:
                    worker.dispatch(e_zero)
                assert exc_zero.value.status_code == 409 and exc_zero.value.error.error.code == "BUDGET_EXCEEDED"

                # Charge 1 valid intent (controller_op_count=1); concurrent distinct forged action sharing count=1 admits at most 1.
                e_one = _envelope(
                    str(uuid4()),
                    inc2_id,
                    lease2.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                )
                ctrl.record_action_intent(e_one, intended_effect="none")
                # SQLite also prevents persisting a twenty-first charge directly.
                with svc._gate:
                    with pytest.raises(sqlite3.IntegrityError, match="controller_op_count"):
                        conn.execute("UPDATE incidents SET controller_op_count = 21 WHERE id = ?", (inc2_id,))
                    conn.execute("UPDATE incidents SET lease_id = NULL WHERE id = ?", (inc2_id,))
                    conn.commit()
                with pytest.raises(RunnerProtocolError) as inconsistent_lease:
                    worker.dispatch(e_one)
                assert inconsistent_lease.value.error.error.code == "LEASE_LOST"

                with svc._gate:
                    conn.execute("UPDATE incidents SET lease_id = ? WHERE id = ?", (lease2.lease_id, inc2_id))
                    conn.commit()

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    def _disp(env_arg: ActionEnvelope) -> int:
                        with RunnerClient(sock, token=CREDS.worker_token) as w2:
                            try:
                                st_c, _ = w2.dispatch(env_arg)
                                return st_c
                            except RunnerProtocolError as ex:
                                return ex.status_code

                    results = list(pool.map(_disp, [e_one, e_zero]))
                assert sorted(results) == [200, 409]

                # Advance through 2..19, verify 20th succeeds, 21st rejected by ControllerStore and forged broker dispatch.
                for idx in range(2, 20):
                    e_n = _envelope(
                        str(uuid4()),
                        inc2_id,
                        lease2.lease_id,
                        {"name": "inspect_health", "arguments": {}},
                        route=init_route,
                    )
                    ctrl.record_action_intent(e_n, intended_effect="none")
                    st_n, _ = worker.dispatch(e_n)
                    assert st_n == 200
                assert StoreReader(conn).get_incident(inc2_id).controller_op_count == 19

                def reserve_last_slot(_: int) -> ActionEnvelope | None:
                    envelope = _envelope(
                        str(uuid4()), inc2_id, lease2.lease_id,
                        {"name": "inspect_revision", "arguments": {}}, route=init_route,
                    )
                    other_conn = connect_sqlite(cfg.db_path)
                    try:
                        ControllerStore(other_conn).record_action_intent(envelope)
                    except BudgetExceededError:
                        return None
                    finally:
                        other_conn.close()
                    return envelope

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    charged = [envelope for envelope in pool.map(reserve_last_slot, range(2)) if envelope]
                assert len(charged) == 1
                e_20 = charged[0]
                ctrl.record_action_intent(e_20)
                st_20, rec_20 = worker.dispatch(e_20)
                assert st_20 == 200 and rec_20.phase == "FINISHED"
                assert StoreReader(conn).get_incident(inc2_id).controller_op_count == 20

                # Duplicate replay of 20th succeeds without exceeding cap.
                st_20_dup, rec_20_dup = worker.dispatch(e_20)
                assert st_20_dup == 200 and rec_20_dup == rec_20

                # 21st rejected by ControllerStore and direct broker check.
                e_21 = _envelope(
                    str(uuid4()),
                    inc2_id,
                    lease2.lease_id,
                    {"name": "inspect_health", "arguments": {}},
                    route=init_route,
                )
                with pytest.raises(BudgetExceededError):
                    ctrl.record_action_intent(e_21, intended_effect="none")
                with svc._gate:
                    conn.execute(
                        """
                        INSERT INTO actions (
                            action_id, incident_id, decision_id, operation, envelope_json,
                            intent_sha256, phase, intended_effect, expected_route_json,
                            created_at, updated_at
                        ) VALUES (?, ?, NULL, 'inspect_health', ?, ?, 'INTENT_RECORDED', 'none', ?, ?, ?)
                        """,
                        (
                            e_21.action_id,
                            inc2_id,
                            e_21.wire_bytes().decode("utf-8"),
                            e_21.intent_sha256,
                            init_route.wire_bytes().decode("utf-8"),
                            T0,
                            T0,
                        ),
                    )
                    conn.commit()
                with pytest.raises(RunnerProtocolError) as exc_21:
                    worker.dispatch(e_21)
                assert exc_21.value.status_code == 409 and exc_21.value.error.error.code == "BUDGET_EXCEEDED"
    finally:
        conn.close()
