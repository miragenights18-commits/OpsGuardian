"""Broker STOP supervisor, lease/deadline watchdog, and cancellable controller task bridge (A06a)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import threading
import time
from typing import Any

from opsguardian.domain.broker import ControlSnapshot
from opsguardian.domain.records import ErrorCode, UnknownUsage
from opsguardian.store.common import StoreReader
from opsguardian.store.controller import ControllerStore
from opsguardian.store.db import parse_utc_ms, utc_now
from opsguardian.store.errors import InvalidStateError, NotFoundError
from runner.executor import reconcile_incomplete_work_and_routes
from runner.ipc.service import BrokerProtocolService
from runner.redact import sanitize_summary


@dataclass
class ActiveModelTask:
    """Tracked in-flight model call binding generation and billing reservation."""

    generation: int
    incident_id: str
    reservation_id: str | None = None
    retained_microusd: int = 0
    cancel_event: threading.Event = field(default_factory=threading.Event)
    cancelled: bool = False
    cancel_reason: str | None = None


class ModelTaskCancellationBridge:
    """Thread-safe controller model task coordinator for immediate STOP/fence cancellation (S18)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: ActiveModelTask | None = None
        self._fenced_generation: int = 0
        self.cancelled_generations: list[int] = []
        self.ignored_late_generations: list[int] = []

    def register_task(
        self,
        *,
        generation: int,
        incident_id: str,
        reservation_id: str | None = None,
        retained_microusd: int = 0,
    ) -> ActiveModelTask:
        with self._lock:
            task = ActiveModelTask(
                generation=generation,
                incident_id=incident_id,
                reservation_id=reservation_id,
                retained_microusd=retained_microusd,
            )
            if generation < self._fenced_generation:
                task.cancelled = True
                task.cancel_reason = "already fenced"
                task.cancel_event.set()
            self._active = task
            return task

    def cancel(self, generation: int, reason: str = "stop requested") -> bool:
        """Immediately signal active model task cancellation; never blocks on provider completion."""
        with self._lock:
            if generation > self._fenced_generation:
                self._fenced_generation = generation
            task = self._active
            if task is None or task.cancelled:
                return False
            task.cancelled = True
            task.cancel_reason = reason
            task.cancel_event.set()
            self.cancelled_generations.append(task.generation)
            return True

    def clear_task(self, task: ActiveModelTask) -> None:
        with self._lock:
            if self._active is task:
                self._active = None

    def should_accept_result(self, task: ActiveModelTask, current_generation: int) -> bool:
        """Return False and record late fenced result if cancelled or generation advanced."""
        with self._lock:
            if task.cancelled or task.cancel_event.is_set() or current_generation != task.generation:
                self.ignored_late_generations.append(task.generation)
                return False
            return True

    def run_stub_task(
        self,
        ctrl_store: ControllerStore,
        *,
        generation: int,
        incident_id: str,
        reservation_id: str,
        retained_microusd: int,
        wait_fn: Callable[[threading.Event], str | None],
        now: str | None = None,
    ) -> str | None:
        """Run a cancellable TEST model stub and retain UnknownUsage if cancelled/fenced."""
        task = self.register_task(
            generation=generation,
            incident_id=incident_id,
            reservation_id=reservation_id,
            retained_microusd=retained_microusd,
        )
        try:
            output = wait_fn(task.cancel_event)
            current_gen = StoreReader(ctrl_store.conn).get_control_snapshot().generation
            if not self.should_accept_result(task, current_gen):
                self._settle_unknown_if_reserved(
                    ctrl_store,
                    incident_id=incident_id,
                    reservation_id=reservation_id,
                    retained_microusd=retained_microusd,
                    now=now,
                )
                return None
            return output
        finally:
            self.clear_task(task)

    @staticmethod
    def _settle_unknown_if_reserved(
        ctrl_store: ControllerStore,
        *,
        incident_id: str,
        reservation_id: str,
        retained_microusd: int,
        now: str | None = None,
    ) -> None:
        try:
            ctrl_store.settle_model_budget(
                UnknownUsage(
                    reservation_id=reservation_id,
                    kind="unknown",
                    retained_microusd=retained_microusd,
                ),
                incident_id=incident_id,
                now=now,
            )
        except (InvalidStateError, NotFoundError):
            pass


class BrokerSupervisor:
    """STOP coordinator, 1s monotonic lease/deadline watchdog, and quiescence verifier (A06a)."""

    def __init__(
        self,
        service: BrokerProtocolService,
        lab: Any,
        *,
        target_id: str = "orders-lab",
        watchdog_interval_s: float = 1.0,
        stop_grace_s: float = 0.35,
        in_flight_settle_s: float = 0.45,
        on_cancel_model: Callable[[int, str], None] | None = None,
    ) -> None:
        self.service = service
        self.lab = lab
        self.target_id = target_id
        self.watchdog_interval_s = watchdog_interval_s
        self.stop_grace_s = stop_grace_s
        self.in_flight_settle_s = in_flight_settle_s
        self.on_cancel_model = on_cancel_model

        self._cycle_lock = threading.Lock()
        self._wakeup = threading.Event()
        self._stop_flag = threading.Event()
        self._thread: threading.Thread | None = None
        self._lease_mono: dict[str, tuple[str, float]] = {}

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._loop, name="opsguardian-supervisor", daemon=True)
        self._thread.start()

    def stop(self, timeout_s: float = 2.0) -> None:
        self._stop_flag.set()
        self._wakeup.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_s)
            self._thread = None

    def handle_stop_requested(self, ctrl: ControlSnapshot | None = None) -> None:
        """Wake supervisor immediately on STOP request and signal model cancellation."""
        if self.on_cancel_model is not None and ctrl is not None:
            self.on_cancel_model(ctrl.generation, ctrl.reason or "stop requested")
        self._wakeup.set()

    def _loop(self) -> None:
        next_poll = time.monotonic() + self.watchdog_interval_s
        while not self._stop_flag.is_set():
            timeout = max(0.01, next_poll - time.monotonic())
            self._wakeup.wait(timeout=timeout)
            self._wakeup.clear()
            if self._stop_flag.is_set():
                break
            try:
                self.run_watchdog_once()
            except Exception:
                # Watchdog must not silently die on transient poll exception; next cycle retries.
                pass
            next_poll = time.monotonic() + self.watchdog_interval_s

    def _monotonic_lease_expired(self, lease_id: str, expires_at: str, stamp: str, use_wall_only: bool) -> bool:
        if use_wall_only:
            return parse_utc_ms(stamp) >= parse_utc_ms(expires_at)
        now_mono = time.monotonic()
        cached = self._lease_mono.get(lease_id)
        if cached is None or cached[0] != expires_at:
            remaining_s = max(0.0, (parse_utc_ms(expires_at) - parse_utc_ms(stamp)) / 1000.0)
            self._lease_mono[lease_id] = (expires_at, now_mono + remaining_s)
        return now_mono >= self._lease_mono[lease_id][1] or parse_utc_ms(stamp) >= parse_utc_ms(expires_at)

    def _terminate_and_settle(self, *, generation: int, reason: str, keep_fenced: bool = True) -> list[tuple[str, str]]:
        if self.on_cancel_model is not None:
            self.on_cancel_model(generation, reason)
        tracker = getattr(self.lab, "tracker", None)
        if tracker is not None:
            try:
                killed_cli = tracker.terminate_active(grace_s=self.stop_grace_s, keep_fenced=keep_fenced)
            except TypeError:
                killed_cli = tracker.terminate_active(grace_s=self.stop_grace_s)
        else:
            killed_cli = []
        deadline = time.monotonic() + self.in_flight_settle_s
        while time.monotonic() < deadline:
            active_cli = tracker.active_count() if tracker is not None else 0
            with self.service._gate:
                in_flight_db = int(
                    self.service.conn.execute(
                        "SELECT COALESCE(SUM(in_flight_count), 0) AS total FROM broker_counters"
                    ).fetchone()["total"]
                )
            if active_cli == 0 and in_flight_db == 0:
                break
            time.sleep(0.02)
        if tracker is not None:
            killed_cli.extend(tracker.drain_killed_records())
        return killed_cli

    def _verify_quiescence_and_close(
        self,
        *,
        generation: int,
        killed_cli: list[tuple[str, str]],
        acknowledged_stop: bool,
        incident_id: str | None,
        error_code: ErrorCode | None,
        reason: str,
        stamp: str,
    ) -> ControlSnapshot:
        unknown_reasons = reconcile_incomplete_work_and_routes(
            self.service.conn, self.lab, now=stamp, gate=self.service._gate
        )
        with self.service._gate:
            ctrl_now = self.service.reader.get_control_snapshot()
            expected_route = ctrl_now.route

        if hasattr(self.lab, "verify_daemon_quiescence"):
            quiescent, q_reason = self.lab.verify_daemon_quiescence(
                active_slot=expected_route.slot if expected_route else None,
                expected_route=expected_route,
                killed_cli_ops=killed_cli,
            )
            if not quiescent:
                unknown_reasons.append(q_reason)
        else:
            q_reason = "quiescence confirmed"

        has_unknown = bool(unknown_reasons)
        with self.service._gate:
            latest_before = self.service.reader.get_control_snapshot()
            stop_effective = acknowledged_stop or latest_before.state == "STOPPING"
            effective_gen = latest_before.generation
            self.service.broker_store.terminalize_interrupted_incident(
                incident_id=incident_id,
                acknowledged_stop=stop_effective and not has_unknown,
                unknown_or_unfinished_active=has_unknown,
                error_code=error_code,
                reason=sanitize_summary(reason),
                now=stamp,
            )
            latest_ctrl = self.service.reader.get_control_snapshot()
            if has_unknown:
                return self.service.broker_store.mark_recovery_required(
                    reason=sanitize_summary("; ".join(unknown_reasons)),
                    now=stamp,
                )
            if stop_effective and latest_ctrl.state == "STOPPING":
                return self.service.broker_store.ack_stop(
                    expected_generation=effective_gen,
                    reason=sanitize_summary(q_reason),
                    now=stamp,
                )
            return self.service.reader.get_control_snapshot()

    def run_watchdog_once(self, *, now: str | None = None) -> ControlSnapshot:
        """Execute one bounded supervisor pass (STOP settlement, lease expiry, safety deadline)."""
        use_wall_only = now is not None
        stamp = now or utc_now()
        with self._cycle_lock:
            with self.service._gate:
                ctrl = self.service.reader.get_control_snapshot()
                lease = self.service.reader.get_lease(self.target_id)
                open_inc = self.service.conn.execute(
                    "SELECT id FROM incidents WHERE terminal_at IS NULL LIMIT 1"
                ).fetchone()
                safety_deadline_at: str | None = None
                if open_inc is not None:
                    cnt = self.service.conn.execute(
                        "SELECT safety_deadline_at FROM broker_counters WHERE incident_id = ?",
                        (open_inc["id"],),
                    ).fetchone()
                    if cnt is not None:
                        safety_deadline_at = cnt["safety_deadline_at"]

            if ctrl.state == "STOPPING":
                killed_cli = self._terminate_and_settle(
                    generation=ctrl.generation, reason=ctrl.reason or "stop requested"
                )
                return self._verify_quiescence_and_close(
                    generation=ctrl.generation,
                    killed_cli=killed_cli,
                    acknowledged_stop=True,
                    incident_id=open_inc["id"] if open_inc is not None else None,
                    error_code=None,
                    reason=ctrl.reason or "stop requested",
                    stamp=stamp,
                )

            if ctrl.state == "RUNNING" and lease is not None:
                safety_exceeded = (
                    safety_deadline_at is not None
                    and parse_utc_ms(stamp) >= parse_utc_ms(safety_deadline_at)
                )
                lease_exceeded = self._monotonic_lease_expired(
                    lease.lease_id, lease.expires_at, stamp, use_wall_only
                )
                if safety_exceeded or lease_exceeded:
                    with self.service._gate:
                        expired = self.service.broker_store.expire_lease(
                            target_id=self.target_id,
                            fence_control=True,
                            force=safety_exceeded,
                            expected_lease_id=lease.lease_id,
                            expected_incident_id=lease.incident_id,
                            expected_generation=lease.generation,
                            now=stamp,
                        )
                        latest_ctrl = self.service.reader.get_control_snapshot()
                    if expired is not None:
                        self._lease_mono.pop(expired.lease_id, None)
                        err: ErrorCode = "DEADLINE" if safety_exceeded else "LEASE_LOST"
                        why = "safety reserve deadline exceeded" if safety_exceeded else "target lease expired"
                        killed_cli = self._terminate_and_settle(
                            generation=latest_ctrl.generation, reason=why, keep_fenced=False
                        )
                        return self._verify_quiescence_and_close(
                            generation=latest_ctrl.generation,
                            killed_cli=killed_cli,
                            acknowledged_stop=False,
                            incident_id=expired.incident_id,
                            error_code=err,
                            reason=why,
                            stamp=stamp,
                        )

            with self.service._gate:
                return self.service.reader.get_control_snapshot()
