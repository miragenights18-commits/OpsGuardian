"""Monitor episode persistence, lease acquisition, and autonomous INVESTIGATING diagnostics (A04a)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from opsguardian.domain.broker import (
    CONTROLLER_INITIAL_DIAGNOSTICS,
    Acceptance,
    ActionEnvelope,
    BrokerOperation,
    CloseRequest,
    LeaseAcquireRequest,
    LeaseHeartbeatRequest,
    PolicyVersion,
    Receipt,
)
from opsguardian.domain.canonical import canonical_sha256
from opsguardian.domain.records import (
    Episode,
    Evidence,
    EvidenceKind,
    Incident,
    Lease,
    RouteRef,
    Source,
    TrustLabel,
)
from opsguardian.policy.engine import PolicyConfig, PolicyContext, authorize_broker_operation
from opsguardian.policy.redaction import sanitize_summary, sanitize_text
from opsguardian.runner_client import (
    RunnerClient,
    RunnerProtocolError,
    RunnerTransportError,
    observe_runner_health_and_control,
)
from opsguardian.store.common import StoreReader
from opsguardian.store.controller import ControllerStore
from opsguardian.store.db import parse_utc_ms, utc_now
from opsguardian.store.errors import LeaseLostError, NotFoundError, StaleGenerationError, StoreError

from .probes import GatewayProber, ProbeOutcome


class StartupNotReadyError(RuntimeError):
    """Raised when startup baseline checks, broker readiness, or clean-incident preconditions fail."""


class UncertainHandoffError(RuntimeError):
    """The handoff encountered a broker action without authoritative outcome."""


class MonitorLifecycleConfig(BaseModel):
    """Validated runtime settings for monitor incident scheduling and diagnostics."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    broker_socket_path: Path
    policy_version: PolicyVersion = "1"
    heartbeat_interval_s: float = Field(default=2.0, gt=0.05, le=10.0)
    dispatch_poll_s: float = Field(default=0.15, gt=0.01, le=2.0)
    dispatch_wait_cap_s: float = Field(default=15.0, gt=0.2, le=60.0)
    require_bootstrap_check: bool = True


@dataclass(frozen=True)
class IncidentHandoff:
    """Evidence and lease snapshot for the synchronous handoff callback.

    The coordinator retains the heartbeat during the callback. The snapshot in
    the completed cycle records that boundary for observers.
    """

    incident: Incident
    lease: Lease
    diagnostic_evidence_ids: list[str]
    generation: int
    diagnostics_blocked_reason: str | None = None


@dataclass(frozen=True)
class CycleResult:
    """Result of one non-overlapping monitor observation + lifecycle pass."""

    probe: ProbeOutcome
    episode: Episode | None
    opened_incident: Incident | None
    stale_sample: bool
    handoff: IncidentHandoff | None


def _utc_plus_seconds(stamp: str, seconds: int) -> str:
    dt = datetime.fromisoformat(stamp) + timedelta(seconds=seconds)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


_BROKER_OP_ADAPTER: TypeAdapter[BrokerOperation] = TypeAdapter(BrokerOperation)


_MINIMUM_DIAGNOSTICS: tuple[tuple[dict[str, Any], EvidenceKind, Source, TrustLabel], ...] = (
    ({"name": "inspect_health", "arguments": {}}, "health", "gateway", "TRUSTED_OBSERVATION"),
    ({"name": "inspect_revision", "arguments": {}}, "revision", "registry", "TRUSTED_OBSERVATION"),
    ({"name": "inspect_diff", "arguments": {}}, "diff", "broker", "UNTRUSTED_CONTENT"),
    ({"name": "inspect_dependency", "arguments": {}}, "dependency_probe", "dependency", "TRUSTED_OBSERVATION"),
    ({"name": "inspect_logs", "arguments": {"component": "app", "lines": 50}}, "log_excerpt", "app", "UNTRUSTED_CONTENT"),
)


def _build_initial_diagnostic_envelope(
    *,
    incident: Incident,
    lease: Lease,
    route: RouteRef,
    policy_version: PolicyVersion,
    op_dict: dict[str, Any],
) -> ActionEnvelope:
    """Build a controller-owned initial diagnostic envelope without decision_id (ADR 0008)."""
    op_name = op_dict.get("name")
    if op_name not in CONTROLLER_INITIAL_DIAGNOSTICS:
        raise ValueError(f"operation {op_name!r} is not an autonomous controller initial diagnostic")
    payload: dict[str, Any] = {
        "protocol_version": "2.3",
        "action_id": str(uuid4()),
        "incident_id": incident.id,
        "target_id": incident.target_id,
        "lease_id": lease.lease_id,
        "generation": incident.generation,
        "expected_route": route.model_dump(mode="json"),
        "deadline_at": incident.deadline_at,
        "policy_version": policy_version,
        "operation": op_dict,
    }
    return ActionEnvelope.model_validate(payload | {"intent_sha256": canonical_sha256(payload)})


class _LeaseHeartbeatThread:
    """Contract-cadence worker lease heartbeat loop cancelled deterministically on stop/exit."""

    def __init__(
        self,
        *,
        socket_path: Path,
        worker_token: str,
        incident_id: str,
        lease_id: str,
        generation: int,
        interval_s: float,
        initial_expires_at: str,
        stop_event: threading.Event,
        utc_clock: Callable[[], str] = utc_now,
    ) -> None:
        self._socket_path = socket_path
        self._worker_token = worker_token
        self._incident_id = incident_id
        self._lease_id = lease_id
        self._generation = generation
        self._interval_s = interval_s
        self._stop_event = stop_event
        self._utc = utc_clock
        ttl_s = max(0.5, (parse_utc_ms(initial_expires_at) - parse_utc_ms(self._utc())) / 1000.0)
        self._lease_deadline_mono = time.monotonic() + ttl_s
        self.fenced_event = threading.Event()
        self._done_event = threading.Event()
        self._thread = threading.Thread(target=self._run, name="opsguardian-lease-hb", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._done_event.set()
        self._thread.join()

    def _run(self) -> None:
        try:
            with RunnerClient(self._socket_path, token=self._worker_token, timeout_s=3.0) as client:
                while not self._done_event.wait(self._interval_s):
                    if self._stop_event.is_set() or self.fenced_event.is_set():
                        return
                    if time.monotonic() >= self._lease_deadline_mono:
                        self.fenced_event.set()
                        return
                    try:
                        resp = client.heartbeat_lease(
                            LeaseHeartbeatRequest(
                                protocol_version="2.3",
                                incident_id=self._incident_id,
                                lease_id=self._lease_id,
                                generation=self._generation,
                            )
                        )
                        ttl_s = max(
                            0.5,
                            (parse_utc_ms(resp.expires_at) - parse_utc_ms(self._utc())) / 1000.0,
                        )
                        self._lease_deadline_mono = time.monotonic() + ttl_s
                    except RunnerProtocolError:
                        self.fenced_event.set()
                        return
                    except Exception:
                        # Fail closed once the known lease horizon elapses under sustained transport loss.
                        if time.monotonic() >= self._lease_deadline_mono:
                            self.fenced_event.set()
                            return
                        continue
        except Exception:
            self.fenced_event.set()
            return


class IncidentLifecycleCoordinator:
    """Executes non-overlapping probes, incident creation, lease acquire, and INVESTIGATING reads."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        prober: GatewayProber,
        policy_config: PolicyConfig,
        lifecycle_config: MonitorLifecycleConfig,
        *,
        worker_token: str,
        on_handoff: Callable[[IncidentHandoff], None] | None = None,
        stop_event: threading.Event | None = None,
        utc_clock: Callable[[], str] | None = None,
    ) -> None:
        self.conn = conn
        self.prober = prober
        self.policy_config = policy_config
        self.config = lifecycle_config
        self._worker_token = worker_token
        self.on_handoff = on_handoff
        self.stop_event = stop_event or threading.Event()
        self._utc = utc_clock or utc_now
        self._cycle_lock = threading.Lock()
        self.ctrl_store = ControllerStore(conn)
        self.reader = StoreReader(conn)

    def verify_startup_baseline(self) -> None:
        """Ensure broker reconciliation ready, bootstrap check passed, and no open incident exists."""
        health, ctrl_obs = observe_runner_health_and_control(
            self.config.broker_socket_path,
            token=self._worker_token,
            timeout_s=1.5,
        )
        if not health.runner_reachable or ctrl_obs.kind != "available":
            raise StartupNotReadyError("broker runner unavailable during controller startup")
        snap = ctrl_obs.snapshot
        if not snap.reconciled or not snap.runner_ready:
            raise StartupNotReadyError(f"broker not ready for monitor activation: state={snap.state}")
        if self.config.require_bootstrap_check:
            chk = self.reader.get_latest_bootstrap_check()
            if chk is None or not chk.passed:
                raise StartupNotReadyError("passed bootstrap baseline check missing")
        open_row = self.conn.execute(
            "SELECT id, state FROM incidents WHERE terminal_at IS NULL LIMIT 1"
        ).fetchone()
        if open_row is not None:
            raise StartupNotReadyError(
                f"controller refuses auto-resume of existing nonterminal incident {open_row['id']}"
            )

    def _build_trigger_evidence(self, probe: ProbeOutcome, inc_id: str) -> tuple[Evidence, str, str]:
        raw = (
            f"monitor probe failed: process_ok={probe.sample.process_ok} "
            f"ready_ok={probe.sample.ready_ok} functional_ok={probe.sample.functional_ok} "
            f"status_codes={probe.status_codes} detail={probe.failure_summary}"
        )
        excerpt, redactions, truncated = sanitize_text(raw, preserve_newlines=False)
        ev_digest = canonical_sha256(excerpt)
        route = probe.sample.route
        fingerprint = canonical_sha256(
            {
                "target_id": probe.sample.target_id,
                "slot": route.slot if route else "none",
                "revision_id": route.revision_id if route else "none",
                "route_epoch": route.route_epoch if route else 0,
                "process_ok": probe.sample.process_ok,
                "ready_ok": probe.sample.ready_ok,
                "functional_ok": probe.sample.functional_ok,
            }
        )
        ev_kwargs: dict[str, Any] = {
            "id": str(uuid4()),
            "incident_id": inc_id,
            "kind": "functional_probe" if (probe.sample.process_ok and probe.sample.ready_ok) else "readiness",
            "source_id": "monitor",
            "observed_at": probe.sample.observed_at,
            "trust_label": "TRUSTED_OBSERVATION",
            "excerpt": excerpt,
            "sha256": ev_digest,
            "truncated": truncated,
            "redaction_count": redactions,
        }
        if route is not None:
            ev_kwargs["route"] = route
        ev = Evidence(**ev_kwargs)
        deadline_at = _utc_plus_seconds(probe.sample.observed_at, self.prober.config.incident_timeout_s)
        return ev, fingerprint, deadline_at

    def _close_incident(
        self, client: RunnerClient, incident: Incident, *, lease: Lease | None = None
    ) -> None:
        attempted = (
            incident.recovery_mode is not None
            or incident.attempt_count > 0
            or incident.state
            in ("EXECUTING", "VERIFYING_CANDIDATE", "PROMOTING", "VERIFYING_ACTIVE", "ROLLING_BACK")
        )
        terminal_state = "FAILED_SAFE" if attempted else "ESCALATED"
        outcome = "failed_safe" if attempted else "escalated"
        close_req = CloseRequest(
            protocol_version="2.3",
            expected_incident_version=incident.version,
            generation=incident.generation,
            terminal_state=terminal_state,
            outcome=outcome,
            **({"error_code": "LEASE_LOST"} if lease is None else {"lease_id": lease.lease_id}),
        )
        try:
            client.close_incident(incident.id, close_req)
        except (RunnerProtocolError, RunnerTransportError):
            try:
                client.get_closure(incident.id)
            except (RunnerProtocolError, RunnerTransportError):
                pass

    def _acquire_lease_after_detected(self, client: RunnerClient, incident: Incident) -> Lease | None:
        req = LeaseAcquireRequest(
            protocol_version="2.3",
            incident_id=incident.id,
            target_id=incident.target_id,
            generation=incident.generation,
        )
        if self.stop_event.is_set():
            self._close_incident(client, incident)
            return None
        try:
            resp = client.acquire_lease(req)
        except RunnerTransportError:
            stored = self.reader.get_lease(incident.target_id)
            if (
                stored is not None
                and stored.incident_id == incident.id
                and stored.generation == incident.generation
            ):
                return stored
            # The broker close independently refuses an unleased close if a lease won the race.
            self._close_incident(client, incident)
            return None
        except RunnerProtocolError:
            self._close_incident(client, incident)
            return None
        return Lease(
            lease_id=resp.lease_id,
            incident_id=incident.id,
            target_id=incident.target_id,
            generation=resp.generation,
            expires_at=resp.expires_at,
        )

    def _dispatch_with_poll(
        self, client: RunnerClient, envelope: ActionEnvelope, fenced_event: threading.Event
    ) -> Receipt | None:
        remaining_s = (parse_utc_ms(envelope.deadline_at) - parse_utc_ms(self._utc())) / 1000.0
        wait_deadline = time.monotonic() + min(self.config.dispatch_wait_cap_s, remaining_s)
        if remaining_s <= 0 or self.stop_event.is_set() or fenced_event.is_set():
            return None
        try:
            status, body = client.dispatch(envelope, timeout_s=min(10.0, wait_deadline - time.monotonic()))
        except RunnerTransportError:
            try:
                lookup_s = wait_deadline - time.monotonic()
                if lookup_s <= 0:
                    return None
                body = client.get_receipt(envelope.action_id, timeout_s=min(lookup_s, 1.5))
                status = 200
            except (RunnerTransportError, RunnerProtocolError):
                return None
        if status == 200 and isinstance(body, Receipt):
            if body.phase in ("FINISHED", "REJECTED", "UNKNOWN"):
                return body
        elif isinstance(body, Acceptance):
            pass
        else:
            return None
        while (lookup_s := wait_deadline - time.monotonic()) > 0:
            if self.stop_event.is_set() or fenced_event.is_set():
                return None
            try:
                rec = client.get_receipt(envelope.action_id, timeout_s=min(lookup_s, 1.5))
                if rec.phase in ("FINISHED", "REJECTED", "UNKNOWN"):
                    return rec
            except RunnerProtocolError:
                return None
            except RunnerTransportError:
                pass
            if self.stop_event.wait(min(self.config.dispatch_poll_s, max(0.0, wait_deadline - time.monotonic()))):
                return None
        return None

    def _collect_minimum_diagnostics(
        self,
        *,
        client: RunnerClient,
        incident: Incident,
        lease: Lease,
        route: RouteRef,
        fenced_event: threading.Event,
    ) -> tuple[Incident, list[str], str | None]:
        collected_ids: list[str] = []
        current_inc = incident
        for op_dict, ev_kind, source_id, trust_label in _MINIMUM_DIAGNOSTICS:
            if self.stop_event.is_set() or fenced_event.is_set():
                break
            now_stamp = self._utc()
            if parse_utc_ms(now_stamp) >= parse_utc_ms(current_inc.deadline_at):
                break
            try:
                ctrl_snap = client.get_control()
            except (RunnerTransportError, RunnerProtocolError):
                break
            if (
                ctrl_snap.state != "RUNNING"
                or not ctrl_snap.reconciled
                or not ctrl_snap.runner_ready
                or ctrl_snap.generation != current_inc.generation
                or ctrl_snap.route != route
            ):
                fenced_event.set()
                break

            op_model = _BROKER_OP_ADAPTER.validate_python(op_dict)
            live_lease = self.reader.get_lease(current_inc.target_id)
            if (
                live_lease is None
                or live_lease.lease_id != lease.lease_id
                or live_lease.incident_id != current_inc.id
                or live_lease.generation != current_inc.generation
            ):
                fenced_event.set()
                break

            try:
                counters = self.reader.get_broker_counters(current_inc.id)
                _, pending_route = self.reader.get_route_state(current_inc.target_id)
            except NotFoundError:
                fenced_event.set()
                break

            ctx = PolicyContext(
                incident=current_inc,
                control=ctrl_snap,
                lease=live_lease,
                counters=counters,
                pending_route_operation=pending_route,
                now=now_stamp,
            )
            policy_dec = authorize_broker_operation(
                op_model,
                ctx,
                self.policy_config,
                decision_id=str(uuid4()),
                expected_route=route,
                bound_decision_id=None,
            )
            if policy_dec.verdict != "allowed":
                break

            envelope = _build_initial_diagnostic_envelope(
                incident=current_inc,
                lease=lease,
                route=route,
                policy_version=self.config.policy_version,
                op_dict=op_dict,
            )
            try:
                self.ctrl_store.record_action_intent(envelope, intended_effect="none", now=now_stamp)
            except (LeaseLostError, StaleGenerationError):
                fenced_event.set()
                break
            except StoreError:
                break

            try:
                receipt = self._dispatch_with_poll(client, envelope, fenced_event)
            except RunnerProtocolError as exc:
                if exc.error.error.code != "BUDGET_EXCEEDED" and exc.error.error.code != "DEADLINE":
                    fenced_event.set()
                break
            if receipt is None or receipt.action_id != envelope.action_id or receipt.phase == "UNKNOWN":
                fenced_event.set()
                break
            if receipt.phase != "FINISHED" or receipt.result is None or receipt.result.effect != "none":
                break
            if receipt.result.status != "OK":
                if receipt.result.error_code in (
                    "STALE_GENERATION",
                    "LEASE_LOST",
                    "CANCELLED",
                    "ROUTE_CONFLICT",
                ):
                    fenced_event.set()
                break
            if receipt.result.observed_route != route or receipt.result.action_id != envelope.action_id:
                fenced_event.set()
                break

            excerpt, redactions, truncated = sanitize_text(
                receipt.result.result_summary, preserve_newlines=True
            )
            ev_kwargs: dict[str, Any] = {
                "id": str(uuid4()),
                "incident_id": current_inc.id,
                "kind": ev_kind,
                "source_id": source_id,
                "observed_at": receipt.result.completed_at,
                "trust_label": trust_label,
                "excerpt": excerpt,
                "sha256": canonical_sha256(excerpt),
                "truncated": truncated,
                "redaction_count": redactions,
                "related_action_id": envelope.action_id,
            }
            if receipt.result.observed_route is not None:
                ev_kwargs["route"] = receipt.result.observed_route
            if receipt.result.artifact_refs:
                ev_kwargs["artifact_ref"] = receipt.result.artifact_refs[0]
            ev = Evidence(**ev_kwargs)
            try:
                self.ctrl_store.append_evidence(ev, now=receipt.result.completed_at)
                self.ctrl_store.attach_action_evidence(
                    envelope.action_id, [ev.id], now=receipt.result.completed_at
                )
            except StoreError:
                break
            collected_ids.append(ev.id)
            current_inc = self.reader.get_incident(current_inc.id)

        current_inc = self.reader.get_incident(incident.id)
        reason = None if len(collected_ids) == len(_MINIMUM_DIAGNOSTICS) else "initial diagnostics incomplete"
        return current_inc, collected_ids, reason

    def _run_incident_lifecycle(self, incident: Incident) -> IncidentHandoff | None:
        with RunnerClient(
            self.config.broker_socket_path, token=self._worker_token, timeout_s=10.0
        ) as client:
            lease = self._acquire_lease_after_detected(client, incident)
            if lease is None:
                return None

            hb = _LeaseHeartbeatThread(
                socket_path=self.config.broker_socket_path,
                worker_token=self._worker_token,
                incident_id=incident.id,
                lease_id=lease.lease_id,
                generation=lease.generation,
                interval_s=self.config.heartbeat_interval_s,
                initial_expires_at=lease.expires_at,
                stop_event=self.stop_event,
                utc_clock=self._utc,
            )
            hb.start()
            try:
                if self.stop_event.is_set() or hb.fenced_event.is_set():
                    return None
                investigating = self.ctrl_store.transition_incident(
                    incident.id,
                    "INVESTIGATING",
                    expected_version=incident.version,
                    satisfied=frozenset({"durable_trigger_and_lease"}),
                    summary="lease acquired; starting fixed minimum diagnostics",
                    now=self._utc(),
                )
                refreshed, ev_ids, blocked_reason = self._collect_minimum_diagnostics(
                    client=client,
                    incident=investigating,
                    lease=lease,
                    route=incident.initial_route,
                    fenced_event=hb.fenced_event,
                )
                if blocked_reason is not None or self.stop_event.is_set() or hb.fenced_event.is_set():
                    return None
                control = client.get_control()
                live_lease = self.reader.get_lease(incident.target_id)
                if (
                    control.state != "RUNNING"
                    or not control.reconciled
                    or not control.runner_ready
                    or control.generation != lease.generation
                    or control.route != incident.initial_route
                    or refreshed.state != "INVESTIGATING"
                    or refreshed.lease_id != lease.lease_id
                    or live_lease is None
                    or live_lease.lease_id != lease.lease_id
                    or parse_utc_ms(self._utc()) >= min(
                        parse_utc_ms(live_lease.expires_at), parse_utc_ms(refreshed.deadline_at)
                    )
                ):
                    return None
                handoff = IncidentHandoff(
                    incident=refreshed,
                    lease=live_lease,
                    diagnostic_evidence_ids=ev_ids,
                    generation=lease.generation,
                )
                # The callback runs synchronously under the coordinator's heartbeat and lock.
                if self.on_handoff is not None and not self.stop_event.is_set() and not hb.fenced_event.is_set():
                    self.on_handoff(handoff)
                return handoff
            except UncertainHandoffError:
                hb.fenced_event.set()
                return None
            except (RunnerProtocolError, RunnerTransportError, StoreError):
                return None
            finally:
                try:
                    latest = self.reader.get_incident(incident.id)
                    if latest.terminal_at is None and not hb.fenced_event.is_set():
                        self._close_incident(client, latest, lease=lease)
                finally:
                    hb.stop()

    def poll_once(self, *, now: str | None = None) -> CycleResult:
        """Execute one serialized probe + durable sample commit + bounded A04a incident lifecycle."""
        if not self._cycle_lock.acquire(blocking=False):
            raise RuntimeError("monitor cycle overlap prevented by non-overlapping cycle lock")
        try:
            probe = self.prober.probe_once(now=now)
            inc_id = str(uuid4())
            trig_ev, fp, deadline_at = self._build_trigger_evidence(probe, inc_id)
            episode, opened, stale = self.ctrl_store.record_monitor_sample(
                probe.sample,
                failure_threshold=self.prober.config.failure_threshold,
                healthy_threshold=self.prober.config.healthy_threshold,
                trigger_evidence=trig_ev,
                incident_id=inc_id,
                fingerprint=fp,
                deadline_at=deadline_at,
            )
            handoff: IncidentHandoff | None = None
            if opened is not None:
                handoff = self._run_incident_lifecycle(opened)
            return CycleResult(
                probe=probe,
                episode=episode,
                opened_incident=opened,
                stale_sample=stale,
                handoff=handoff,
            )
        finally:
            self._cycle_lock.release()
