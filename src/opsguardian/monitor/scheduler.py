"""Non-overlapping monitor polling scheduler with the controller lifetime lock (A04a)."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack
import threading

from .lifecycle import CycleResult, IncidentLifecycleCoordinator


class MonitorScheduler:
    """Single-worker non-overlapping monitor scheduler respecting STOP and cycle completion intervals."""

    def __init__(
        self,
        coordinator: IncidentLifecycleCoordinator,
        *,
        lock_context_factory: Callable[[], AbstractContextManager[object]],
        poll_interval_s: float | None = None,
        on_cycle: Callable[[CycleResult], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        self.coordinator = coordinator
        self.poll_interval_s = (
            poll_interval_s if poll_interval_s is not None else coordinator.prober.config.poll_interval_s
        )
        self._lock_context_factory = lock_context_factory
        self._on_cycle = on_cycle
        self._on_error = on_error
        self._stop_event = coordinator.stop_event
        self._thread: threading.Thread | None = None
        self._lock_stack: ExitStack | None = None

    def run_once(self, *, now: str | None = None) -> CycleResult:
        return self.coordinator.poll_once(now=now)

    def start(self, *, verify_baseline: bool = True) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        stack = ExitStack()
        try:
            stack.enter_context(self._lock_context_factory())
            if verify_baseline:
                self.coordinator.verify_startup_baseline()
        except Exception:
            stack.close()
            raise
        self._lock_stack = stack
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="opsguardian-monitor", daemon=True)
        self._thread.start()

    def stop(self, timeout_s: float = 3.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_s)
            if self._thread.is_alive():
                raise RuntimeError("monitor scheduler thread failed to stop within timeout")
            self._thread = None
        if self._lock_stack is not None:
            self._lock_stack.close()
            self._lock_stack = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                res = self.coordinator.poll_once()
                if self._on_cycle is not None:
                    self._on_cycle(res)
            except Exception as exc:
                if self._on_error is not None:
                    self._on_error(exc)
            # Schedule next cycle AFTER previous completion (CONTRACTS §10.3: no overlapping cycles).
            if self._stop_event.wait(timeout=self.poll_interval_s):
                break

    def __enter__(self) -> "MonitorScheduler":
        self.start(verify_baseline=True)
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()
