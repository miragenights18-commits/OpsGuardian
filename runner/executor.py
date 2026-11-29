"""Trusted real broker executor, journaled route CAS, verification, and startup reconciliation (A03b)."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
import difflib
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Literal
from uuid import uuid4

from lab.application.config import LabConfig, load_lab_config
from lab.verifier.suite import validate_verifier_output
from opsguardian.domain.broker import (
    ActionEnvelope,
    ControlSnapshot,
    FaultRequest,
    OperatorReceipt,
    OperatorResult,
    Receipt,
    Reconciliation,
    ToolResult,
)
from opsguardian.domain.records import (
    ArtifactRef,
    CandidateRef,
    ControlState,
    ErrorCode,
    Incident,
    RouteRef,
    VerificationReceipt,
)
from opsguardian.domain.wire import Slot
from opsguardian.store import (
    BrokerStore,
    ConflictError,
    InvalidStateError,
    LeaseLostError,
    NotFoundError,
    RouteConflictError,
    StaleGenerationError,
    StaleReceiptError,
    StoreReader,
    utc_now,
)
from opsguardian.store.db import parse_utc_ms

from runner.config import (
    BrokerConfig,
    BrokerResourceJournal,
    SlotRuntimeRecord,
    ensure_safe_subpath,
)
from runner.lab_ops import ContainerSnapshot, LabOperations
from runner.redact import sanitize_summary, write_sanitized_artifact


class CrashWindowError(RuntimeError):
    """Explicit test-only exception simulating a mid-operation broker crash."""


@dataclass(frozen=True)
class CrashWindowHooks:
    """Explicit TEST-only fault injection hooks for crash-window unit tests."""

    is_test_double: bool = True
    fail_before_pointer_write: bool = False
    fail_after_pointer_write: bool = False
    fail_before_receipt_commit: bool = False
    fail_after_restart_before_metadata: bool = False
    fail_before_rollback_pointer_write: bool = False


def _other_slot(slot: Slot) -> Slot:
    return "B" if slot == "A" else "A"


def _service_app(slot: Slot) -> str:
    return f"app-{slot.lower()}"


def _service_catalog(slot: Slot) -> str:
    return f"catalog-{slot.lower()}"


def _duration_ms(started_mono: float) -> int:
    return max(0, int((time.monotonic() - started_mono) * 1000))


def _opt(**kwargs: Any) -> dict[str, Any]:
    return {k: v for k, v in kwargs.items() if v is not None}


def _rejected(
    action_id: str,
    started_at: str,
    started_mono: float,
    error_code: ErrorCode,
    summary: str,
    *,
    observed_route: RouteRef | None = None,
) -> Receipt:
    return Receipt(
        action_id=action_id,
        phase="REJECTED",
        result=ToolResult(
            action_id=action_id,
            status="DENIED",
            error_code=error_code,
            started_at=started_at,
            completed_at=utc_now(),
            duration_ms=_duration_ms(started_mono),
            evidence_ids=[],
            result_summary=sanitize_summary(summary),
            artifact_refs=[],
            effect="none",
            **_opt(observed_route=observed_route),
        ),
    )


def _finished(
    action_id: str,
    started_at: str,
    started_mono: float,
    *,
    status: Literal["OK", "FAILED", "TIMEOUT", "CANCELLED"] = "OK",
    effect: Literal["none", "applied"] = "none",
    summary: str,
    error_code: ErrorCode | None = None,
    observed_route: RouteRef | None = None,
    candidate: CandidateRef | None = None,
    artifact_refs: list[str] | None = None,
    verification: VerificationReceipt | None = None,
) -> Receipt:
    return Receipt(
        action_id=action_id,
        phase="FINISHED",
        result=ToolResult(
            action_id=action_id,
            status=status,
            started_at=started_at,
            completed_at=utc_now(),
            duration_ms=_duration_ms(started_mono),
            evidence_ids=[],
            result_summary=sanitize_summary(summary),
            artifact_refs=artifact_refs or [],
            effect=effect,
            **_opt(error_code=error_code, observed_route=observed_route, candidate=candidate),
        ),
        **_opt(verification=verification),
    )


def _unknown_receipt(
    action_id: str,
    started_at: str,
    started_mono: float,
    summary: str,
    *,
    observed_route: RouteRef | None = None,
) -> Receipt:
    return Receipt(
        action_id=action_id,
        phase="UNKNOWN",
        result=ToolResult(
            action_id=action_id,
            status="UNKNOWN",
            started_at=started_at,
            completed_at=utc_now(),
            duration_ms=_duration_ms(started_mono),
            evidence_ids=[],
            result_summary=sanitize_summary(summary),
            artifact_refs=[],
            effect="unknown",
            **_opt(observed_route=observed_route),
        ),
    )


def _map_finalize_error(exc: Exception) -> ErrorCode:
    if isinstance(exc, StaleGenerationError):
        return "STALE_GENERATION"
    if isinstance(exc, StaleReceiptError):
        return "STALE_RECEIPT"
    if isinstance(exc, RouteConflictError):
        return "ROUTE_CONFLICT"
    if isinstance(exc, LeaseLostError):
        return "LEASE_LOST"
    return "INVALID_STATE"


def _db_max_slot_epoch(conn: sqlite3.Connection) -> int:
    max_ep = 0
    rs = conn.execute("SELECT COALESCE(MAX(slot_epoch), 0) AS ep FROM route_state").fetchone()
    if rs is not None:
        max_ep = max(max_ep, int(rs["ep"]))
    cand = conn.execute("SELECT COALESCE(MAX(slot_epoch), 0) AS ep FROM candidates").fetchone()
    if cand is not None:
        max_ep = max(max_ep, int(cand["ep"]))
    for row in conn.execute("SELECT before_route_json, after_route_json FROM route_journal").fetchall():
        for col in ("before_route_json", "after_route_json"):
            raw = row[col]
            if raw:
                route = RouteRef.from_wire(raw.encode("utf-8"))
                max_ep = max(max_ep, route.slot_epoch)
    return max_ep


def reconcile_incomplete_work_and_routes(
    conn: sqlite3.Connection,
    lab: LabOperations,
    *,
    now: str | None = None,
    gate: threading.RLock | None = None,
) -> list[str]:
    """Reconcile pending routes, incomplete broker receipts, and operator ops without holding gate across I/O."""
    stamp = now or utc_now()
    lock: Any = gate if gate is not None else nullcontext()
    broker_store = BrokerStore(conn)
    reader = StoreReader(conn)

    with lock:
        ctrl = reader.get_control_snapshot()
        db_route = ctrl.route
        pending_rj = [
            dict(r)
            for r in conn.execute("SELECT * FROM route_journal WHERE outcome_effect = 'pending'").fetchall()
        ]

    file_route = lab.read_route_file()
    probe = lab.probe_gateway()
    unknown_reasons: list[str] = []

    if db_route is None or file_route is None:
        unknown_reasons.append("missing authoritative route state or pointer file")

    with lock:
        ctrl = reader.get_control_snapshot()
        for row in pending_rj:
            action_id = row["action_id"]
            before = RouteRef.from_wire(row["before_route_json"].encode("utf-8"))
            if file_route is not None and probe.route == file_route:
                if file_route == before:
                    broker_store.complete_route_change(
                        action_id=action_id,
                        outcome_effect="none",
                        after_route=None,
                        readback_route=probe.route,
                        generation=ctrl.generation,
                        now=stamp,
                    )
                elif file_route.route_epoch > before.route_epoch:
                    broker_store.complete_route_change(
                        action_id=action_id,
                        outcome_effect="applied",
                        after_route=file_route,
                        readback_route=probe.route,
                        generation=ctrl.generation,
                        now=stamp,
                    )
                    unknown_reasons.append(f"pending route action {action_id} applied before restart")
                else:
                    unknown_reasons.append(f"non-monotonic route pointer on {action_id}")
            else:
                broker_store.complete_route_change(
                    action_id=action_id,
                    outcome_effect="unknown",
                    after_route=file_route,
                    readback_route=probe.route,
                    generation=ctrl.generation,
                    now=stamp,
                )
                unknown_reasons.append(f"unconfirmed pending route change {action_id}")

        refreshed_route = reader.get_control_snapshot().route
        if refreshed_route is not None and file_route is not None and refreshed_route != file_route:
            unknown_reasons.append("route_state disagrees with active route pointer file")
        if file_route is not None and probe.reachable and probe.route != file_route:
            unknown_reasons.append("gateway observed route disagrees with route pointer file")

        incomplete_actions = [
            dict(r)
            for r in conn.execute(
                """
                SELECT br.action_id, a.envelope_json
                FROM broker_receipts br
                JOIN actions a ON a.action_id = br.action_id
                WHERE br.phase IN ('ACCEPTED', 'RUNNING')
                """
            ).fetchall()
        ]
        for row in incomplete_actions:
            env = ActionEnvelope.from_wire(row["envelope_json"].encode("utf-8"))
            if env.operation.name.startswith("inspect_"):
                rec = Receipt(
                    action_id=env.action_id,
                    phase="FINISHED",
                    result=ToolResult(
                        action_id=env.action_id,
                        status="CANCELLED",
                        completed_at=stamp,
                        duration_ms=0,
                        observed_route=file_route,
                        evidence_ids=[],
                        result_summary="read-only action interrupted",
                        artifact_refs=[],
                        effect="none",
                    ),
                )
            else:
                rec = Receipt(
                    action_id=env.action_id,
                    phase="UNKNOWN",
                    result=ToolResult(
                        action_id=env.action_id,
                        status="UNKNOWN",
                        completed_at=stamp,
                        duration_ms=0,
                        observed_route=file_route,
                        evidence_ids=[],
                        result_summary="mutating or verifying action interrupted before terminal receipt",
                        artifact_refs=[],
                        effect="unknown",
                    ),
                )
                unknown_reasons.append(f"interrupted action {env.action_id} ({env.operation.name})")
            broker_store.record_action_result(rec, env, now=stamp)

        incomplete_ops = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM operator_operations WHERE phase IN ('ACCEPTED', 'RUNNING')"
            ).fetchall()
        ]
        for row in incomplete_ops:
            before = RouteRef.from_wire(row["expected_route_json"].encode("utf-8"))
            broker_store.record_operator_receipt(
                OperatorReceipt(
                    operation_id=row["operation_id"],
                    phase="UNKNOWN",
                    result=OperatorResult(
                        effect="unknown",
                        status="UNKNOWN",
                        generation=int(row["expected_generation"]),
                        before=before,
                        completed_at=stamp,
                    ),
                )
            )
            unknown_reasons.append(f"interrupted operator operation {row['operation_id']}")

        has_prior_unknown_receipt = bool(
            conn.execute(
                "SELECT 1 FROM broker_receipts WHERE phase = 'UNKNOWN' LIMIT 1"
            ).fetchone()
            or conn.execute(
                "SELECT 1 FROM route_journal WHERE outcome_effect = 'unknown' LIMIT 1"
            ).fetchone()
        )
        if has_prior_unknown_receipt and not unknown_reasons:
            unknown_reasons.append("existing UNKNOWN receipt or route journal requires reconciliation")

    if refreshed_route is not None:
        active_snap = lab.inspect_container(_service_app(refreshed_route.slot))
        if not active_snap.running:
            unknown_reasons.append(f"active container {_service_app(refreshed_route.slot)} not running")

    return unknown_reasons


def reconcile_startup_state(
    conn: sqlite3.Connection,
    config: BrokerConfig,
    lab: LabOperations,
    *,
    now: str | None = None,
) -> ControlSnapshot:
    """Reconcile journaled state, Docker/route reality, leases, and open incidents on startup (CONTRACTS §10.1)."""
    del config
    stamp = now or utc_now()
    broker_store = BrokerStore(conn)
    reader = StoreReader(conn)
    unknown_reasons = reconcile_incomplete_work_and_routes(conn, lab, now=stamp)

    ctrl = reader.get_control_snapshot()
    if hasattr(lab, "verify_daemon_quiescence"):
        quiescent, q_reason = lab.verify_daemon_quiescence(
            active_slot=ctrl.route.slot if ctrl.route else None,
            expected_route=ctrl.route,
        )
        if not quiescent:
            unknown_reasons.append(q_reason)

    # Expire any leftover worker lease across broker process restarts and fence RUNNING generation.
    broker_store.expire_lease(target_id="orders-lab", fence_control=True, force=True, now=stamp)
    latest_ctrl = reader.get_control_snapshot()

    open_rows = conn.execute("SELECT id FROM incidents WHERE terminal_at IS NULL").fetchall()
    acknowledged_stop = latest_ctrl.state in ("STOPPING", "STOPPED") and not unknown_reasons
    for row in open_rows:
        broker_store.terminalize_interrupted_incident(
            incident_id=row["id"],
            acknowledged_stop=acknowledged_stop,
            unknown_or_unfinished_active=bool(unknown_reasons or latest_ctrl.state == "RECOVERY_REQUIRED"),
            reason="startup reconciliation closed interrupted incident",
            now=stamp,
        )

    if unknown_reasons:
        return broker_store.mark_recovery_required(
            reason=sanitize_summary("; ".join(unknown_reasons)), now=stamp
        )

    latest_ctrl = reader.get_control_snapshot()
    if latest_ctrl.state == "STOPPING":
        return broker_store.ack_stop(
            expected_generation=latest_ctrl.generation,
            reason="startup verified quiescence and acknowledged STOP",
            now=stamp,
        )
    if latest_ctrl.state in ("RUNNING", "STOPPED") and not latest_ctrl.reconciled:
        return broker_store.mark_reconciled(expected_generation=latest_ctrl.generation, now=stamp)
    return latest_ctrl


class BrokerExecutor:
    """Real broker ActionExecutor implementing typed A03b lab, journal, and CAS workflows."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        config: BrokerConfig,
        lab: LabOperations,
        *,
        gate: threading.RLock | None = None,
        crash_hooks: CrashWindowHooks | None = None,
        allow_crash_hooks: bool = False,
    ) -> None:
        if crash_hooks is not None and not allow_crash_hooks:
            raise ValueError("TEST crash_hooks requires explicit allow_crash_hooks=True")
        self.conn = conn
        self.config = config
        self.lab = lab
        self.gate = gate or threading.RLock()
        self.crash_hooks = crash_hooks
        self.broker_store = BrokerStore(conn)
        self.reader = StoreReader(conn)
        self.journal = BrokerResourceJournal(config.journal_file)
        self._handlers: dict[str, Callable[[ActionEnvelope, str, float], Receipt]] = {
            "inspect_health": self._op_inspect_health,
            "inspect_logs": self._op_inspect_logs,
            "inspect_revision": self._op_inspect_revision,
            "inspect_diff": self._op_inspect_diff,
            "inspect_dependency": self._op_inspect_dependency,
            "inspect_source": self._op_inspect_source,
            "create_candidate": self._op_create_candidate,
            "verify_candidate": self._op_verify_candidate,
            "discard_candidate": self._op_discard_candidate,
            "promote_candidate": self._op_promote_candidate,
            "verify_active": self._op_verify_active,
            "rollback_slot": self._op_rollback_slot,
            "restart_dependency": self._op_restart_dependency,
            "reconcile": self._op_reconcile,
            "finalize_resolution": self._op_finalize_resolution,
        }

    def execute(self, envelope: ActionEnvelope) -> Receipt:
        started_at = utc_now()
        started_mono = time.monotonic()
        handler = self._handlers.get(envelope.operation.name)
        if handler is None:
            return _rejected(
                envelope.action_id,
                started_at,
                started_mono,
                "UNKNOWN_TOOL",
                f"unsupported operation {envelope.operation.name}",
            )
        return handler(envelope, started_at, started_mono)

    def _gate_control_and_route(self) -> tuple[ControlSnapshot, RouteRef | None]:
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            rs = self.conn.execute(
                "SELECT pending_operation FROM route_state WHERE target_id = ?",
                (self.config.target_id,),
            ).fetchone()
            pending = bool(rs["pending_operation"]) if rs is not None else False
            return ctrl, None if pending else ctrl.route

    def _next_slot_epoch(self, _slot: Slot) -> int:
        with self.gate:
            db_max = _db_max_slot_epoch(self.conn)
            j_data = self.journal.load()
            j_ep = max(
                (int(v["slot_epoch"]) for v in j_data.values() if isinstance(v, dict) and "slot_epoch" in v),
                default=0,
            )
            return max(1, max(db_max, j_ep) + 1)

    def _active_candidate_row(self, incident_id: str) -> CandidateRef | None:
        row = self.conn.execute(
            "SELECT record_json FROM candidates WHERE incident_id = ? AND lifecycle_state = 'ACTIVE'",
            (incident_id,),
        ).fetchone()
        return CandidateRef.from_wire(row["record_json"].encode("utf-8")) if row is not None else None

    def _write_artifact(self, raw_text: str) -> list[str]:
        artifact_id = str(uuid4())
        write_sanitized_artifact(self.config.artifacts_dir, artifact_id, raw_text)
        return [artifact_id]

    def _readback_active_route(
        self, expected: RouteRef, *, retries: int = 8, delay_s: float = 0.05
    ) -> tuple[RouteRef | None, RouteRef | None]:
        file_route = self.lab.read_route_file()
        gw_route: RouteRef | None = None
        for idx in range(retries):
            probe = self.lab.probe_gateway()
            gw_route = probe.route
            if file_route == expected and gw_route == expected:
                return file_route, gw_route
            if idx + 1 < retries:
                time.sleep(delay_s)
                file_route = self.lab.read_route_file()
        return file_route, gw_route

    def _op_inspect_health(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        probe = self.lab.probe_gateway()
        file_route = self.lab.read_route_file()
        route = probe.route or file_route
        app_snap = (
            self.lab.inspect_container(_service_app(route.slot)) if route is not None else None
        )
        cat_snap = (
            self.lab.inspect_container(_service_catalog(route.slot)) if route is not None else None
        )
        summary = (
            f"{probe.summary}; health_ok={probe.health_ok} ready_ok={probe.ready_ok} "
            f"functional_ok={probe.functional_ok}"
        )
        if app_snap is not None and cat_snap is not None:
            summary += f"; app={app_snap.status} dependency={cat_snap.status}"
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=probe.route,
            summary=summary,
        )

    def _op_inspect_logs(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        args = env.operation.arguments
        ctrl, _ = self._gate_control_and_route()
        route = ctrl.route
        if route is None:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="ROUTE_CONFLICT",
                summary="cannot inspect logs without authoritative route",
            )
        service = (
            _service_app(route.slot) if args.component == "app" else _service_catalog(route.slot)
        )
        raw_logs = self.lab.read_logs(service, lines=args.lines)
        art_ids = self._write_artifact(raw_logs)
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=route,
            artifact_refs=art_ids,
            summary=f"logs({service}, lines={args.lines}): {raw_logs}",
        )

    def _op_inspect_revision(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        ctrl, _ = self._gate_control_and_route()
        route = ctrl.route
        file_route = self.lab.read_route_file()
        if route is None:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="ROUTE_CONFLICT",
                summary="authoritative route missing",
            )
        app_snap = self.lab.inspect_container(_service_app(route.slot))
        slot_cfg = self.lab.read_slot_config(route.slot)
        known = self.config.known_good_artifact
        matches_known_good = route.revision_id == known.revision_id
        summary = (
            f"slot={route.slot} slot_epoch={route.slot_epoch} route_epoch={route.route_epoch} "
            f"rev={route.revision_id[:12]} file_match={file_route == route} "
            f"known_good={matches_known_good} catalog_port={slot_cfg.catalog_port} "
            f"timeout_ms={slot_cfg.request_timeout_ms} container_running={app_snap.running}"
        )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=route,
            summary=summary,
        )

    def _op_inspect_diff(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        ctrl, _ = self._gate_control_and_route()
        route = ctrl.route
        if route is None:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="ROUTE_CONFLICT",
                summary="authoritative route missing",
            )
        base_cfg = self.config.baseline_config_path.read_text(encoding="utf-8").splitlines()
        cur_cfg = self.lab.read_slot_file(route.slot, "config").splitlines()
        cfg_diff = "\n".join(
            difflib.unified_diff(base_cfg, cur_cfg, fromfile="baseline/config.json", tofile=f"slot-{route.slot}/config.json", lineterm="")
        )
        base_src = (self.config.base_app_dir / "pricing.py").read_text(encoding="utf-8").splitlines()
        cur_src = self.lab.read_slot_file(route.slot, "business").splitlines()
        src_diff = "\n".join(
            difflib.unified_diff(base_src, cur_src, fromfile="baseline/pricing.py", tofile=f"slot-{route.slot}/pricing.py", lineterm="")
        )
        combined = "\n".join(part for part in (cfg_diff, src_diff) if part) or "no differences vs baseline"
        art_ids = self._write_artifact(combined)
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=route,
            artifact_refs=art_ids,
            summary=f"diff({route.slot}): {combined}",
        )

    def _op_inspect_dependency(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        ctrl, _ = self._gate_control_and_route()
        route = ctrl.route
        if route is None:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="ROUTE_CONFLICT",
                summary="authoritative route missing",
            )
        cat_snap = self.lab.inspect_container(_service_catalog(route.slot))
        probe = self.lab.probe_gateway()
        summary = (
            f"dependency={cat_snap.service} running={cat_snap.running} status={cat_snap.status} "
            f"gateway_ready={probe.ready_ok}"
        )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=route,
            summary=summary,
        )

    def _op_inspect_source(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        ctrl, _ = self._gate_control_and_route()
        route = ctrl.route
        if route is None:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="ROUTE_CONFLICT",
                summary="authoritative route missing",
            )
        file_kind = env.operation.arguments.file
        content = self.lab.read_slot_file(route.slot, file_kind)
        art_ids = self._write_artifact(content)
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=route,
            artifact_refs=art_ids,
            summary=f"source({file_kind}, slot={route.slot}): {content}",
        )

    def _op_create_candidate(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            inc = self.reader.get_incident(env.incident_id)
            if ctrl.state != "RUNNING" or ctrl.generation != env.generation:
                return _rejected(
                    env.action_id, started_at, started_mono, "STALE_GENERATION", "control state no longer RUNNING"
                )
            if inc.recovery_mode == "rollback" or self._active_candidate_row(env.incident_id) is not None:
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "active candidate already exists or rollback mode active"
                )
            if ctrl.route != env.expected_route:
                return _rejected(
                    env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "route mismatch on candidate creation"
                )
            active_route = ctrl.route
            candidate_slot = _other_slot(active_route.slot)
            next_epoch = self._next_slot_epoch(candidate_slot)

        strat = env.operation.arguments.strategy
        base_cfg = load_lab_config(self.config.baseline_config_path, catalog_host=f"catalog-{candidate_slot.lower()}")
        reg_id = self.config.known_good_artifact.registry_id
        if strat.kind == "known_good":
            target_cfg = base_cfg
        elif strat.key == "catalog_port":
            target_cfg = LabConfig(
                catalog_port=int(strat.value),
                request_timeout_ms=base_cfg.request_timeout_ms,
                catalog_host=f"catalog-{candidate_slot.lower()}",
            )
        else:
            target_cfg = LabConfig(
                catalog_port=base_cfg.catalog_port,
                request_timeout_ms=int(strat.value),
                catalog_host=f"catalog-{candidate_slot.lower()}",
            )

        with self.gate:
            ctrl_now = self.reader.get_control_snapshot()
            if ctrl_now.state != "RUNNING" or ctrl_now.generation != env.generation:
                return _finished(
                    env.action_id,
                    started_at,
                    started_mono,
                    status="CANCELLED",
                    effect="none",
                    observed_route=ctrl_now.route,
                    summary="candidate staging cancelled by control stop before slot write",
                )
        artifact = self.lab.stage_slot(
            candidate_slot, config_obj=target_cfg, pricing_src=None, registry_id=reg_id
        )
        with self.gate:
            ctrl_now2 = self.reader.get_control_snapshot()
            if ctrl_now2.state != "RUNNING" or ctrl_now2.generation != env.generation:
                return _finished(
                    env.action_id,
                    started_at,
                    started_mono,
                    status="CANCELLED",
                    effect="none",
                    observed_route=ctrl_now2.route,
                    summary="candidate container recreate cancelled by control stop before docker up",
                )
        snap = self.lab.recreate_service(_service_app(candidate_slot), wait_running=True)
        self.journal.save_slot(
            SlotRuntimeRecord(
                slot=candidate_slot,
                slot_epoch=next_epoch,
                revision_id=artifact.revision_id,
                app_container_id=snap.container_id,
                app_started_at=snap.started_at,
            )
        )
        cand = CandidateRef(
            candidate_id=str(uuid4()),
            incident_id=env.incident_id,
            slot=candidate_slot,
            artifact=artifact,
            slot_epoch=next_epoch,
            created_generation=env.generation,
            base_route=active_route,
            created_at=utc_now(),
        )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="applied",
            candidate=cand,
            summary=f"candidate {cand.candidate_id} staged on slot {candidate_slot} epoch {next_epoch}",
        )

    def _op_verify_candidate(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            cand = self._active_candidate_row(env.incident_id)
            if cand is None or cand.candidate_id != env.operation.arguments.candidate_id:
                return _rejected(
                    env.action_id, started_at, started_mono, "TARGET_SCOPE", "requested candidate is not active"
                )
            if ctrl.route is None or cand.slot == ctrl.route.slot or cand.base_route != env.expected_route:
                return _rejected(
                    env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "candidate base route mismatch"
                )
        if not self.lab.verify_slot_artifact(cand.slot, cand.artifact):
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="STALE_RECEIPT",
                effect="none",
                candidate=cand,
                summary="candidate artifact digest verification failed before test suite",
            )
        rc, out, timed_out = self.lab.run_verifier(subject="candidate", slot=cand.slot)
        if timed_out:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="TIMEOUT",
                error_code="VERIFY_FAILED",
                effect="none",
                candidate=cand,
                summary="candidate verification timed out",
            )
        if rc < 0:
            with self.gate:
                post_ctrl = self.reader.get_control_snapshot()
            if post_ctrl.state in ("STOPPING", "STOPPED"):
                return _finished(
                    env.action_id,
                    started_at,
                    started_mono,
                    status="CANCELLED",
                    error_code="CANCELLED",
                    effect="none",
                    candidate=cand,
                    summary="candidate verification cancelled by STOP",
                )
        try:
            parsed = validate_verifier_output(
                out.encode("utf-8"),
                expected_suite_sha256=self.config.expected_suite_sha256,
                expected_subject="candidate",
            )
        except Exception as exc:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="VERIFY_FAILED",
                effect="none",
                candidate=cand,
                summary=f"untrusted or malformed candidate verifier output: {exc}",
            )
        passed = bool(parsed["passed"]) and rc == 0
        ver_err = None if passed else (parsed.get("error_code") or "VERIFY_FAILED")
        vr = VerificationReceipt(
            verification_id=str(uuid4()),
            incident_id=env.incident_id,
            action_id=env.action_id,
            subject="candidate",
            candidate_id=cand.candidate_id,
            route=None,
            revision_id=cand.artifact.revision_id,
            slot_epoch=cand.slot_epoch,
            generation=env.generation,
            suite_sha256=parsed["suite_sha256"],
            assertions=parsed["assertions"],
            process_exit_code=rc,
            stability_samples=parsed["stability_samples"],
            started_at=parsed["started_at"],
            completed_at=parsed["completed_at"],
            duration_ms=parsed["duration_ms"],
            passed=passed,
            **_opt(error_code=ver_err),
        )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK" if passed else "FAILED",
            error_code=ver_err,
            effect="none",
            candidate=cand,
            verification=vr,
            summary=f"candidate verification passed={passed} exit={rc}",
        )

    def _op_discard_candidate(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            cand = self._active_candidate_row(env.incident_id)
            if cand is None or cand.candidate_id != env.operation.arguments.candidate_id:
                return _rejected(
                    env.action_id, started_at, started_mono, "TARGET_SCOPE", "candidate not active"
                )
            if ctrl.route is None or cand.slot == ctrl.route.slot:
                return _rejected(
                    env.action_id, started_at, started_mono, "TARGET_SCOPE", "cannot discard active slot"
                )
            next_epoch = self._next_slot_epoch(cand.slot)

        base_cfg = load_lab_config(
            self.config.baseline_config_path, catalog_host=f"catalog-{cand.slot.lower()}"
        )
        artifact = self.lab.stage_slot(
            cand.slot, config_obj=base_cfg, pricing_src=None, registry_id=self.config.known_good_artifact.registry_id
        )
        snap = self.lab.recreate_service(_service_app(cand.slot), wait_running=True)
        if not self.lab.verify_slot_artifact(cand.slot, artifact):
            return _unknown_receipt(
                env.action_id,
                started_at,
                started_mono,
                f"discard readback mismatch on slot {cand.slot}",
            )
        self.journal.save_slot(
            SlotRuntimeRecord(
                slot=cand.slot,
                slot_epoch=next_epoch,
                revision_id=artifact.revision_id,
                app_container_id=snap.container_id,
                app_started_at=snap.started_at,
            )
        )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="applied",
            summary=f"candidate {cand.candidate_id} discarded and slot {cand.slot} restored to baseline",
        )

    def _op_promote_candidate(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        args = env.operation.arguments
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            inc = self.reader.get_incident(env.incident_id)
            cand = self._active_candidate_row(env.incident_id)
            if cand is None or cand.candidate_id != args.candidate_id:
                return _rejected(
                    env.action_id, started_at, started_mono, "TARGET_SCOPE", "candidate not active"
                )
            if ctrl.state != "RUNNING" or ctrl.generation != env.generation or inc.recovery_mode == "rollback":
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "promotion forbidden in current state"
                )
            if ctrl.route is None or ctrl.route != env.expected_route or cand.slot == ctrl.route.slot:
                return _rejected(
                    env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "route conflict on promotion"
                )
            v_row = self.conn.execute(
                "SELECT record_json FROM verification_receipts WHERE verification_id = ?",
                (args.verification_id,),
            ).fetchone()
            if v_row is None:
                return _rejected(
                    env.action_id, started_at, started_mono, "STALE_RECEIPT", "candidate verification not found"
                )
            ver = VerificationReceipt.from_wire(v_row["record_json"].encode("utf-8"))
            age_ms = parse_utc_ms(utc_now()) - parse_utc_ms(ver.completed_at)
            if (
                not ver.passed
                or ver.subject != "candidate"
                or ver.candidate_id != cand.candidate_id
                or ver.incident_id != env.incident_id
                or ver.generation != env.generation
                or ver.suite_sha256 != self.config.expected_suite_sha256
                or ver.revision_id != cand.artifact.revision_id
                or ver.slot_epoch != cand.slot_epoch
                or age_ms < 0
                or age_ms > 60_000
            ):
                return _rejected(
                    env.action_id, started_at, started_mono, "STALE_RECEIPT", "verification receipt stale or mismatched"
                )
            if not self.lab.verify_slot_artifact(cand.slot, cand.artifact):
                return _rejected(
                    env.action_id, started_at, started_mono, "STALE_RECEIPT", "candidate bytes/digest changed before promotion"
                )
            before_route = ctrl.route
            after_route = RouteRef(
                target_id=self.config.target_id,
                slot=cand.slot,
                revision_id=cand.artifact.revision_id,
                slot_epoch=cand.slot_epoch,
                route_epoch=before_route.route_epoch + 1,
            )
            self.broker_store.journal_route_change(
                action_id=env.action_id,
                incident_id=env.incident_id,
                operation="promote_candidate",
                before_route=before_route,
            )

        if self.crash_hooks and self.crash_hooks.fail_before_pointer_write:
            with self.gate:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="none",
                    after_route=None,
                    readback_route=self.lab.read_route_file(),
                    generation=env.generation,
                )
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="ROUTE_CONFLICT",
                effect="none",
                observed_route=before_route,
                summary="pointer write failed before route switch; route unchanged",
            )

        with self.gate:
            ctrl_now = self.reader.get_control_snapshot()
            if ctrl_now.state != "RUNNING" or ctrl_now.generation != env.generation:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="none",
                    after_route=None,
                    readback_route=self.lab.read_route_file(),
                    generation=ctrl_now.generation,
                )
                return _finished(
                    env.action_id,
                    started_at,
                    started_mono,
                    status="CANCELLED",
                    effect="none",
                    observed_route=before_route,
                    summary="promotion cancelled by control STOP before route pointer write",
                )
            try:
                self.lab.write_route_file(after_route)
            except Exception as exc:
                read_after_err = self.lab.read_route_file()
                if read_after_err == before_route:
                    self.broker_store.complete_route_change(
                        action_id=env.action_id,
                        outcome_effect="none",
                        after_route=None,
                        readback_route=read_after_err,
                        generation=env.generation,
                    )
                    return _finished(
                        env.action_id,
                        started_at,
                        started_mono,
                        status="FAILED",
                        error_code="ROUTE_CONFLICT",
                        effect="none",
                        observed_route=before_route,
                        summary=f"route pointer write aborted cleanly: {exc}",
                    )
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="unknown",
                    after_route=after_route,
                    readback_route=read_after_err,
                    generation=env.generation,
                )
                self.broker_store.mark_recovery_required(reason="route pointer write error")
                return _unknown_receipt(
                    env.action_id, started_at, started_mono, f"uncertain route write: {exc}"
                )

        if self.crash_hooks and self.crash_hooks.fail_after_pointer_write:
            raise CrashWindowError("simulated crash after route pointer write before journal completion")

        file_route, gw_route = self._readback_active_route(after_route)
        if file_route != after_route or gw_route != after_route:
            with self.gate:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="unknown",
                    after_route=after_route,
                    readback_route=gw_route or file_route,
                    generation=env.generation,
                )
                self.broker_store.mark_recovery_required(reason="gateway/file route readback mismatch")
            return _unknown_receipt(
                env.action_id,
                started_at,
                started_mono,
                "gateway readback did not match promoted route",
                observed_route=gw_route or file_route,
            )

        if self.crash_hooks and self.crash_hooks.fail_before_receipt_commit:
            raise CrashWindowError("simulated crash before durable receipt commit")

        with self.gate:
            self.broker_store.complete_route_change(
                action_id=env.action_id,
                outcome_effect="applied",
                after_route=after_route,
                readback_route=gw_route,
                generation=env.generation,
                candidate_id=cand.candidate_id,
            )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="applied",
            observed_route=after_route,
            summary=f"promoted candidate {cand.candidate_id} to slot {after_route.slot} route_epoch={after_route.route_epoch}",
        )

    def _op_verify_active(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            expected_route = ctrl.route
            if expected_route is None or expected_route != env.expected_route:
                return _rejected(
                    env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "route mismatch on active verification"
                )
        file_route, gw_route = self._readback_active_route(expected_route, retries=3, delay_s=0.05)
        if file_route != expected_route or (gw_route is not None and gw_route != expected_route):
            return _rejected(
                env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "live route readback disagrees with expected_route"
            )
        rc, out, timed_out = self.lab.run_verifier(subject="active", expected_route=expected_route)
        if timed_out:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="TIMEOUT",
                error_code="VERIFY_FAILED",
                effect="none",
                observed_route=expected_route,
                summary="active verification timed out",
            )
        if rc < 0:
            with self.gate:
                post_ctrl = self.reader.get_control_snapshot()
            if post_ctrl.state in ("STOPPING", "STOPPED"):
                return _finished(
                    env.action_id,
                    started_at,
                    started_mono,
                    status="CANCELLED",
                    error_code="CANCELLED",
                    effect="none",
                    observed_route=expected_route,
                    summary="active verification cancelled by STOP",
                )
        try:
            parsed = validate_verifier_output(
                out.encode("utf-8"),
                expected_suite_sha256=self.config.expected_suite_sha256,
                expected_subject="active",
                expected_route=expected_route,
            )
        except Exception as exc:
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="VERIFY_FAILED",
                effect="none",
                observed_route=expected_route,
                summary=f"untrusted or malformed active verifier output: {exc}",
            )
        after_file = self.lab.read_route_file()
        route_unchanged = after_file == expected_route
        passed = bool(parsed["passed"]) and rc == 0 and route_unchanged
        ver_err = None if passed else (parsed.get("error_code") or "VERIFY_FAILED")
        vr = VerificationReceipt(
            verification_id=str(uuid4()),
            incident_id=env.incident_id,
            action_id=env.action_id,
            subject="active",
            candidate_id=None,
            route=expected_route,
            revision_id=expected_route.revision_id,
            slot_epoch=expected_route.slot_epoch,
            route_epoch=expected_route.route_epoch,
            generation=env.generation,
            suite_sha256=parsed["suite_sha256"],
            assertions=parsed["assertions"],
            process_exit_code=rc,
            stability_samples=parsed["stability_samples"],
            started_at=parsed["started_at"],
            completed_at=parsed["completed_at"],
            duration_ms=parsed["duration_ms"],
            passed=passed,
            **_opt(error_code=ver_err),
        )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK" if passed else "FAILED",
            error_code=ver_err,
            effect="none",
            observed_route=expected_route,
            verification=vr,
            summary=f"active verification passed={passed} exit={rc} route_epoch={expected_route.route_epoch}",
        )

    def _op_rollback_slot(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        promo_action_id = env.operation.arguments.promotion_action_id
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            inc = self.reader.get_incident(env.incident_id)
            if ctrl.state != "RUNNING" or ctrl.generation != env.generation:
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "rollback forbidden unless control RUNNING"
                )
            if inc.recovery_mode != "candidate":
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "rollback permitted only once in candidate mode"
                )
            prior_rb = self.conn.execute(
                "SELECT 1 FROM route_journal WHERE incident_id = ? AND operation = 'rollback_slot' AND outcome_effect != 'none'",
                (env.incident_id,),
            ).fetchone()
            if prior_rb is not None:
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "second rollback forbidden"
                )
            rj = self.conn.execute(
                "SELECT * FROM route_journal WHERE action_id = ? AND incident_id = ? AND operation = 'promote_candidate' AND outcome_effect = 'applied'",
                (promo_action_id, env.incident_id),
            ).fetchone()
            if rj is None:
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "applied promotion journal entry not found"
                )
            prev_route = RouteRef.from_wire(rj["before_route_json"].encode("utf-8"))
            if ctrl.route is None or ctrl.route != env.expected_route or ctrl.route.slot == prev_route.slot:
                return _rejected(
                    env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "route state mismatch on rollback"
                )

        prev_snap = self.lab.inspect_container(_service_app(prev_route.slot))
        if not prev_snap.running:
            return _rejected(
                env.action_id, started_at, started_mono, "INVALID_STATE", f"previous slot {prev_route.slot} container missing/stopped"
            )

        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            inc = self.reader.get_incident(env.incident_id)
            if ctrl.state != "RUNNING" or ctrl.generation != env.generation:
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "rollback forbidden unless control RUNNING"
                )
            if inc.recovery_mode != "candidate":
                return _rejected(
                    env.action_id, started_at, started_mono, "INVALID_STATE", "rollback permitted only once in candidate mode"
                )
            if ctrl.route is None or ctrl.route != env.expected_route or ctrl.route.slot == prev_route.slot:
                return _rejected(
                    env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "route state mismatch on rollback"
                )
            before_route = ctrl.route
            prev_slot_epoch = max(prev_route.slot_epoch, before_route.slot_epoch, _db_max_slot_epoch(self.conn))
            after_route = RouteRef(
                target_id=self.config.target_id,
                slot=prev_route.slot,
                revision_id=prev_route.revision_id,
                slot_epoch=prev_slot_epoch,
                route_epoch=before_route.route_epoch + 1,
            )
            self.broker_store.journal_route_change(
                action_id=env.action_id,
                incident_id=env.incident_id,
                operation="rollback_slot",
                before_route=before_route,
            )

        if self.crash_hooks and self.crash_hooks.fail_before_rollback_pointer_write:
            with self.gate:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="none",
                    after_route=None,
                    readback_route=self.lab.read_route_file(),
                    generation=env.generation,
                )
            return _finished(
                env.action_id,
                started_at,
                started_mono,
                status="FAILED",
                error_code="ROUTE_CONFLICT",
                effect="none",
                observed_route=before_route,
                summary="rollback pointer write aborted before swap",
            )

        with self.gate:
            ctrl_now = self.reader.get_control_snapshot()
            if ctrl_now.state != "RUNNING" or ctrl_now.generation != env.generation:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="none",
                    after_route=None,
                    readback_route=self.lab.read_route_file(),
                    generation=ctrl_now.generation,
                )
                return _finished(
                    env.action_id,
                    started_at,
                    started_mono,
                    status="CANCELLED",
                    effect="none",
                    observed_route=before_route,
                    summary="rollback cancelled by STOP before pointer write",
                )
            self.lab.write_route_file(after_route)

        file_route, gw_route = self._readback_active_route(after_route)
        if file_route != after_route or gw_route != after_route:
            with self.gate:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="unknown",
                    after_route=after_route,
                    readback_route=gw_route or file_route,
                    generation=env.generation,
                )
                self.broker_store.mark_recovery_required(reason="rollback route readback mismatch")
            return _unknown_receipt(
                env.action_id, started_at, started_mono, "rollback readback mismatch", observed_route=gw_route or file_route
            )

        with self.gate:
            self.broker_store.complete_route_change(
                action_id=env.action_id,
                outcome_effect="applied",
                after_route=after_route,
                readback_route=gw_route,
                generation=env.generation,
            )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="applied",
            observed_route=after_route,
            summary=f"rolled back to slot {after_route.slot} route_epoch={after_route.route_epoch}",
        )

    def _op_restart_dependency(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            if ctrl.state != "RUNNING" or ctrl.generation != env.generation:
                return _rejected(
                    env.action_id, started_at, started_mono, "STALE_GENERATION", "control state not RUNNING"
                )
            if ctrl.route is None or ctrl.route != env.expected_route:
                return _rejected(
                    env.action_id, started_at, started_mono, "ROUTE_CONFLICT", "route conflict before dependency restart"
                )
            before_route = ctrl.route
            next_slot_ep = self._next_slot_epoch(before_route.slot)
            after_route = RouteRef(
                target_id=self.config.target_id,
                slot=before_route.slot,
                revision_id=before_route.revision_id,
                slot_epoch=next_slot_ep,
                route_epoch=before_route.route_epoch + 1,
            )
            self.broker_store.journal_route_change(
                action_id=env.action_id,
                incident_id=env.incident_id,
                operation="restart_dependency",
                before_route=before_route,
            )

        cat_snap = self.lab.recreate_service(_service_catalog(before_route.slot), wait_running=True)
        if self.crash_hooks and self.crash_hooks.fail_after_restart_before_metadata:
            with self.gate:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="unknown",
                    after_route=after_route,
                    readback_route=self.lab.read_route_file(),
                    generation=env.generation,
                )
                self.broker_store.mark_recovery_required(reason="metadata write failed after dependency restart")
            return _unknown_receipt(
                env.action_id,
                started_at,
                started_mono,
                "dependency restarted but route metadata update failed",
                observed_route=before_route,
            )

        with self.gate:
            ctrl_now = self.reader.get_control_snapshot()
            if ctrl_now.state != "RUNNING" or ctrl_now.generation != env.generation:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="unknown",
                    after_route=after_route,
                    readback_route=self.lab.read_route_file(),
                    generation=ctrl_now.generation,
                )
                self.broker_store.mark_recovery_required(
                    reason="control stop interrupted dependency restart before route metadata update"
                )
                return _unknown_receipt(
                    env.action_id,
                    started_at,
                    started_mono,
                    "control stop interrupted dependency restart before route metadata update",
                    observed_route=before_route,
                )
            self.lab.write_route_file(after_route)

        file_route, gw_route = self._readback_active_route(after_route)
        if file_route != after_route or gw_route != after_route:
            with self.gate:
                self.broker_store.complete_route_change(
                    action_id=env.action_id,
                    outcome_effect="unknown",
                    after_route=after_route,
                    readback_route=gw_route or file_route,
                    generation=env.generation,
                )
                self.broker_store.mark_recovery_required(reason="dependency restart route readback mismatch")
            return _unknown_receipt(
                env.action_id, started_at, started_mono, "dependency restart route readback mismatch"
            )

        app_snap = self.lab.inspect_container(_service_app(before_route.slot))
        self.journal.save_slot(
            SlotRuntimeRecord(
                slot=before_route.slot,
                slot_epoch=next_slot_ep,
                revision_id=before_route.revision_id,
                app_container_id=app_snap.container_id,
                app_started_at=app_snap.started_at,
                catalog_container_id=cat_snap.container_id,
                catalog_started_at=cat_snap.started_at,
            )
        )
        with self.gate:
            self.broker_store.complete_route_change(
                action_id=env.action_id,
                outcome_effect="applied",
                after_route=after_route,
                readback_route=gw_route,
                generation=env.generation,
            )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="applied",
            observed_route=after_route,
            summary=f"restarted catalog-{before_route.slot.lower()} slot_epoch={next_slot_ep} route_epoch={after_route.route_epoch}",
        )

    def _op_reconcile(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        with self.gate:
            ctrl_init = self.reader.get_control_snapshot()
        file_route = self.lab.read_route_file()
        probe = self.lab.probe_gateway()
        observed_route = probe.route or file_route or ctrl_init.route
        active_snap = (
            self.lab.inspect_container(_service_app(observed_route.slot))
            if observed_route is not None
            else None
        )
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            target_action_id = env.operation.arguments.action_id
            if target_action_id is not None:
                row = self.conn.execute(
                    "SELECT br.phase, a.operation FROM broker_receipts br JOIN actions a ON a.action_id = br.action_id WHERE br.action_id = ?",
                    (target_action_id,),
                ).fetchone()
                if row is not None and row["phase"] == "UNKNOWN":
                    rec_effect: Literal["none", "applied", "unknown"] = "unknown"
                    rj = self.conn.execute(
                        "SELECT before_route_json, after_route_json, outcome_effect FROM route_journal WHERE action_id = ?",
                        (target_action_id,),
                    ).fetchone()
                    if rj is not None:
                        before_r = RouteRef.from_wire(rj["before_route_json"].encode("utf-8"))
                        after_r = (
                            RouteRef.from_wire(rj["after_route_json"].encode("utf-8"))
                            if rj["after_route_json"] is not None
                            else None
                        )
                        if rj["outcome_effect"] == "applied" and (
                            after_r is None or (file_route == after_r and probe.route == after_r)
                        ):
                            rec_effect = "applied"
                        elif rj["outcome_effect"] == "none" and file_route == before_r and probe.route == before_r:
                            rec_effect = "none"
                        elif after_r is not None and file_route == after_r and probe.route == after_r:
                            rec_effect = "applied"
                        elif file_route == before_r and probe.route == before_r:
                            rec_effect = "none"
                    observed_at = utc_now()
                    rec = Reconciliation(
                        reconciliation_id=str(uuid4()),
                        action_id=target_action_id,
                        incident_id=env.incident_id,
                        operation=row["operation"],
                        started_at=started_at,
                        observed_at=observed_at,
                        recorded_at=utc_now(),
                        route=observed_route,
                        control_state=ctrl.state,
                        generation=ctrl.generation,
                        effect=rec_effect,
                        evidence_refs=[],
                        audit_sequence=1,
                    )
                    self.broker_store.record_action_reconciliation(rec)
        active_desc = f"active={active_snap.status}" if active_snap is not None else "active=unknown"
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=observed_route,
            summary=f"reconciled control={ctrl.state} reconciled={ctrl.reconciled} {active_desc} {probe.summary}",
        )

    def _op_finalize_resolution(
        self, env: ActionEnvelope, started_at: str, started_mono: float
    ) -> Receipt:
        args = env.operation.arguments
        probe = self.lab.probe_gateway()
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            expected_route = ctrl.route
            file_route = self.lab.read_route_file()
            if (
                expected_route is None
                or expected_route != env.expected_route
                or file_route != expected_route
                or (probe.reachable and probe.route != expected_route)
            ):
                return _rejected(
                    env.action_id,
                    started_at,
                    started_mono,
                    "ROUTE_CONFLICT",
                    "gateway/file/DB route mismatch blocks finalize_resolution",
                    observed_route=probe.route or file_route,
                )
            try:
                resolved = self.broker_store.finalize_resolution(
                    incident_id=env.incident_id,
                    expected_incident_version=args.expected_incident_version,
                    generation=env.generation,
                    lease_id=env.lease_id,
                    verification_id=args.verification_id,
                    expected_suite_sha256=self.config.expected_suite_sha256,
                    outcome=args.outcome,
                    now=utc_now(),
                )
            except (
                InvalidStateError,
                StaleGenerationError,
                StaleReceiptError,
                RouteConflictError,
                LeaseLostError,
                ConflictError,
                NotFoundError,
            ) as exc:
                return _rejected(
                    env.action_id,
                    started_at,
                    started_mono,
                    _map_finalize_error(exc),
                    str(exc),
                    observed_route=expected_route,
                )
        return _finished(
            env.action_id,
            started_at,
            started_mono,
            status="OK",
            effect="none",
            observed_route=expected_route,
            summary=f"finalized incident {resolved.id} RESOLVED outcome={resolved.outcome} version={resolved.version}",
        )

    def execute_operator_fault(self, req: FaultRequest) -> OperatorReceipt:
        """Execute an already-admitted operator fault scenario cleanly under broker ownership."""
        with self.gate:
            ctrl = self.reader.get_control_snapshot()
            if ctrl.state != "RUNNING" or not ctrl.reconciled or ctrl.generation != req.expected_generation:
                return OperatorReceipt(
                    operation_id=req.operation_id,
                    phase="REJECTED",
                    result=OperatorResult(
                        effect="none",
                        status="DENIED",
                        generation=ctrl.generation,
                        before=req.expected_route,
                        completed_at=utc_now(),
                        error_code="STALE_GENERATION" if ctrl.generation != req.expected_generation else "INVALID_STATE",
                    ),
                )
            if ctrl.route is None or ctrl.route != req.expected_route:
                return OperatorReceipt(
                    operation_id=req.operation_id,
                    phase="REJECTED",
                    result=OperatorResult(
                        effect="none",
                        status="DENIED",
                        generation=ctrl.generation,
                        before=ctrl.route or req.expected_route,
                        completed_at=utc_now(),
                        error_code="ROUTE_CONFLICT",
                    ),
                )
            before_route = ctrl.route
            slot = before_route.slot
            next_slot_ep = self._next_slot_epoch(slot)

        base_cfg = load_lab_config(
            self.config.baseline_config_path, catalog_host=f"catalog-{slot.lower()}"
        )
        cfg_bad = load_lab_config(
            self.config.fault_fixtures_dir / "config_mismatch" / "config.json",
            catalog_host=f"catalog-{slot.lower()}",
        )
        reg_pricing = self.config.fault_fixtures_dir / "regression_source" / "pricing.py"

        reg_id = self.config.known_good_artifact.registry_id
        if req.scenario == "config":
            artifact = self.lab.stage_slot(
                slot, config_obj=cfg_bad, pricing_src=None, registry_id=reg_id
            )
            app_snap = self.lab.recreate_service(_service_app(slot), wait_running=True)
            cat_snap = self.lab.inspect_container(_service_catalog(slot))
        elif req.scenario == "dependency":
            artifact = self.lab.stage_slot(
                slot, config_obj=base_cfg, pricing_src=None, registry_id=reg_id
            )
            if artifact.revision_id != before_route.revision_id:
                app_snap = self.lab.recreate_service(_service_app(slot), wait_running=True)
            else:
                app_snap = self.lab.inspect_container(_service_app(slot))
            cat_snap = self.lab.stop_service(_service_catalog(slot))
        elif req.scenario == "regression":
            artifact = self.lab.stage_slot(
                slot, config_obj=base_cfg, pricing_src=reg_pricing, registry_id=reg_id
            )
            app_snap = self.lab.recreate_service(_service_app(slot), wait_running=True)
            cat_snap = self.lab.inspect_container(_service_catalog(slot))
        else:
            artifact = self.lab.stage_slot(
                slot, config_obj=cfg_bad, pricing_src=reg_pricing, registry_id=reg_id
            )
            cat_snap = self.lab.stop_service(_service_catalog(slot))
            app_snap = self.lab.recreate_service(_service_app(slot), wait_running=True)

        after_route = RouteRef(
            target_id=self.config.target_id,
            slot=slot,
            revision_id=artifact.revision_id,
            slot_epoch=next_slot_ep,
            route_epoch=before_route.route_epoch + 1,
        )
        with self.gate:
            ctrl_now = self.reader.get_control_snapshot()
            if ctrl_now.state != "RUNNING" or ctrl_now.generation != req.expected_generation:
                self.broker_store.mark_recovery_required(
                    reason="operator fault interrupted by control state change before route pointer update"
                )
                return OperatorReceipt(
                    operation_id=req.operation_id,
                    phase="UNKNOWN",
                    result=OperatorResult(
                        effect="unknown",
                        status="UNKNOWN",
                        generation=ctrl_now.generation,
                        before=before_route,
                        completed_at=utc_now(),
                        error_code="UNKNOWN_EFFECT",
                    ),
                )
            self.lab.write_route_file(after_route)
        file_route, gw_route = self._readback_active_route(after_route)
        if file_route != after_route or gw_route != after_route:
            with self.gate:
                self.broker_store.mark_recovery_required(reason="operator fault route readback mismatch")
            return OperatorReceipt(
                operation_id=req.operation_id,
                phase="UNKNOWN",
                result=OperatorResult(
                    effect="unknown",
                    status="UNKNOWN",
                    generation=req.expected_generation,
                    before=before_route,
                    completed_at=utc_now(),
                    error_code="UNKNOWN_EFFECT",
                ),
            )
        self.journal.save_slot(
            SlotRuntimeRecord(
                slot=slot,
                slot_epoch=next_slot_ep,
                revision_id=artifact.revision_id,
                app_container_id=app_snap.container_id,
                app_started_at=app_snap.started_at,
                catalog_container_id=cat_snap.container_id,
                catalog_started_at=cat_snap.started_at,
            )
        )
        return OperatorReceipt(
            operation_id=req.operation_id,
            phase="FINISHED",
            result=OperatorResult(
                effect="applied",
                status="OK",
                generation=req.expected_generation,
                before=before_route,
                after=after_route,
                completed_at=utc_now(),
            ),
        )
