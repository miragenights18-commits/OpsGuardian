"""Broker runtime launcher and lifecycle manager (A06a: no LLM launch yet)."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
import signal
import sqlite3
import sys
import threading

from opsguardian.domain.broker import ControlSnapshot
from opsguardian.store.db import connect_sqlite, verify_schema_version
from opsguardian.store.errors import SchemaMismatchError
from runner.config import BrokerConfig, ensure_safe_subpath
from runner.executor import BrokerExecutor, reconcile_startup_state
from runner.ipc.auth import BrokerCredentials
from runner.ipc.server import UdsBrokerServer
from runner.ipc.service import BrokerProtocolService
from runner.lab_ops import LabDockerOps, SubprocessTracker
from runner.locks import acquire_broker_locks
from runner.relay import read_token_file
from runner.supervisor import BrokerSupervisor


class StartupValidationError(RuntimeError):
    """Raised when prebootstrapped schema, registry, or namespace prerequisites fail."""


def validate_prebootstrapped_runtime(
    conn: sqlite3.Connection,
    *,
    target_id: str = "orders-lab",
    expected_registry_hash: str | None = None,
) -> str:
    """Validate migrated DB schema, enabled target row, and expected registry_hash (S39)."""
    verify_schema_version(conn)
    row = conn.execute(
        "SELECT target_id, registry_hash, enabled FROM targets WHERE target_id = ?",
        (target_id,),
    ).fetchone()
    if row is None or not bool(row["enabled"]):
        raise StartupValidationError(f"target {target_id!r} is missing or disabled; run bootstrap first")
    actual_hash = str(row["registry_hash"])
    if expected_registry_hash is not None and actual_hash != expected_registry_hash:
        raise SchemaMismatchError(
            f"target registry hash mismatch: {actual_hash} != {expected_registry_hash}"
        )
    return actual_hash


class BrokerRuntime:
    """Managed single-broker runtime holding locks, reconciled state, UDS server, and watchdog."""

    def __init__(
        self,
        config: BrokerConfig,
        credentials: BrokerCredentials,
        *,
        socket_path: Path | None = None,
        expected_registry_hash: str | None = None,
        watchdog_interval_s: float = 1.0,
        on_cancel_model: Callable[[int, str], None] | None = None,
        lab: LabDockerOps | None = None,
        launch_model: bool = False,
    ) -> None:
        if launch_model:
            raise NotImplementedError("LLM controller runtime is deferred to A04a/A04b")
        if config.target_id != "orders-lab":
            raise StartupValidationError(f"unsupported target_id: {config.target_id}")
        self.config = config
        self.credentials = credentials
        self.socket_path = socket_path or (config.runtime_dir / "broker" / "broker.sock")
        ensure_safe_subpath(config.runtime_dir, self.socket_path)
        self.expected_registry_hash = expected_registry_hash
        self.watchdog_interval_s = watchdog_interval_s
        self.on_cancel_model = on_cancel_model
        self.lab = lab or LabDockerOps(config, tracker=SubprocessTracker())

        self._stack = ExitStack()
        self.conn: sqlite3.Connection | None = None
        self.service: BrokerProtocolService | None = None
        self.supervisor: BrokerSupervisor | None = None
        self.server: UdsBrokerServer | None = None
        self.startup_control: ControlSnapshot | None = None

    def start(self) -> ControlSnapshot:
        db_path = self.config.runtime_dir / "opsguardian.db"
        if not db_path.is_file():
            raise StartupValidationError(f"prebootstrapped database missing: {db_path}")

        try:
            self._stack.enter_context(acquire_broker_locks(self.config.runtime_dir))
            conn = connect_sqlite(db_path)
            self._stack.callback(conn.close)
            self.conn = conn

            validate_prebootstrapped_runtime(
                conn,
                target_id=self.config.target_id,
                expected_registry_hash=self.expected_registry_hash,
            )

            self.startup_control = reconcile_startup_state(conn, self.config, self.lab)
            if self.startup_control.state == "RUNNING":
                self.lab.tracker.clear_fence()
            else:
                self.lab.tracker.begin_fence()
            gate = threading.RLock()
            executor = BrokerExecutor(conn, self.config, self.lab, gate=gate)
            service = BrokerProtocolService(
                conn,
                executor=executor,
                lease_seconds=self.config.lease_seconds,
                gate=gate,
            )
            supervisor = BrokerSupervisor(
                service,
                self.lab,
                target_id=self.config.target_id,
                watchdog_interval_s=self.watchdog_interval_s,
                on_cancel_model=self.on_cancel_model,
            )
            service.on_stop_requested = supervisor.handle_stop_requested
            server = UdsBrokerServer(self.socket_path, service, self.credentials)
            server.start()
            self._stack.callback(server.stop)
            supervisor.start()
            self._stack.callback(supervisor.stop)

            self.service = service
            self.supervisor = supervisor
            self.server = server
            return self.startup_control
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        self._stack.close()
        self.supervisor = None
        self.server = None
        self.service = None
        self.conn = None

    def __enter__(self) -> "BrokerRuntime":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()


def load_credentials_from_paths(
    *, worker_token_file: Path, operator_token_file: Path, stop_relay_token_file: Path
) -> BrokerCredentials:
    return BrokerCredentials(
        worker_token=read_token_file(worker_token_file),
        operator_token=read_token_file(operator_token_file),
        stop_relay_token=read_token_file(stop_relay_token_file),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpsGuardian trusted broker runtime (A06a)")
    parser.add_argument("--config-json", type=Path, required=True, help="Validated BrokerConfig JSON path")
    parser.add_argument("--socket", type=Path, default=None, help="Override broker UDS socket inside runtime_dir")
    parser.add_argument("--expected-registry-hash", default=None, help="Expected targets.registry_hash")
    parser.add_argument("--worker-token-file", type=Path, required=True)
    parser.add_argument("--operator-token-file", type=Path, required=True)
    parser.add_argument("--stop-relay-token-file", type=Path, required=True)
    parser.add_argument("--watchdog-interval", type=float, default=1.0)
    parser.add_argument("--duration", type=float, default=0.0, help="Optional max runtime seconds (0 = wait for signal)")
    parser.add_argument("--no-model", action="store_true", default=True, help="Broker-only runtime without LLM launch")
    args = parser.parse_args(argv)

    if args.config_json.is_symlink():
        raise StartupValidationError(f"config file cannot be a symlink: {args.config_json}")
    cfg = BrokerConfig.model_validate_json(args.config_json.read_text(encoding="utf-8"))
    creds = load_credentials_from_paths(
        worker_token_file=args.worker_token_file,
        operator_token_file=args.operator_token_file,
        stop_relay_token_file=args.stop_relay_token_file,
    )

    shutdown_event = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda _s, _f: shutdown_event.set())

    with BrokerRuntime(
        cfg,
        creds,
        socket_path=args.socket,
        expected_registry_hash=args.expected_registry_hash or cfg.known_good_artifact.revision_id,
        watchdog_interval_s=args.watchdog_interval,
        launch_model=False,
    ) as runtime:
        assert runtime.startup_control is not None
        print(runtime.startup_control.wire_bytes().decode("utf-8"), flush=True)
        if args.duration > 0:
            shutdown_event.wait(timeout=args.duration)
        else:
            shutdown_event.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
