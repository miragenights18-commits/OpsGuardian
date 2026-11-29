"""Operator reset (live UDS) and offline disposable lab reset under maintenance.lock (A06a)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys
import time

from opsguardian.domain.broker import ControlSnapshot, ResetRequest
from opsguardian.domain.records import RouteRef
from opsguardian.runner_client import RunnerClient
from opsguardian.store.audit import append_audit_event
from opsguardian.store.broker import BrokerStore
from opsguardian.store.common import StoreReader
from opsguardian.store.db import connect_sqlite, utc_now, verify_schema_version, write_tx
from opsguardian.store.errors import InvalidStateError
from lab.application.config import load_lab_config
from runner.config import BrokerConfig
from runner.executor import reconcile_incomplete_work_and_routes
from runner.lab_ops import LabDockerOps, SubprocessTracker
from runner.locks import maintenance_lock
from runner.relay import read_token_file


def request_operator_reset(
    socket_path: Path,
    *,
    operator_token: str,
    expected_generation: int,
    timeout_s: float = 5.0,
) -> ControlSnapshot:
    """Invoke POST /v1/control/reset over UDS with operator role credentials (rejects RECOVERY_REQUIRED)."""
    with RunnerClient(socket_path, token=operator_token, timeout_s=timeout_s) as client:
        return client.reset(
            ResetRequest(
                protocol_version="2.3",
                expected_generation=expected_generation,
                confirm=True,
            )
        )


def offline_reset_lab(
    config: BrokerConfig,
    *,
    confirm_recovery_reset: bool = False,
    skip_docker: bool = False,
    lab: LabDockerOps | None = None,
    now: str | None = None,
) -> tuple[ControlSnapshot, RouteRef]:
    """Reset the disposable test lab cleanly under exclusive maintenance.lock without deleting audit history."""
    stamp = now or utc_now()
    db_path = config.runtime_dir / "opsguardian.db"
    if not db_path.is_file():
        raise InvalidStateError(f"database missing: {db_path}")

    lab_ops = lab or LabDockerOps(config, tracker=SubprocessTracker())

    with maintenance_lock(config.runtime_dir, exclusive=True):
        conn = connect_sqlite(db_path)
        try:
            verify_schema_version(conn)
            reader = StoreReader(conn)
            ctrl = reader.get_control_snapshot()

            if ctrl.state == "RECOVERY_REQUIRED" and not confirm_recovery_reset:
                raise InvalidStateError(
                    "RECOVERY_REQUIRED requires explicit confirm_recovery_reset=True after manual inspection"
                )
            if not ctrl.reconciled and not confirm_recovery_reset:
                raise InvalidStateError("cannot reset unreconciled control state without confirm_recovery_reset=True")
            if ctrl.state == "STOPPING":
                raise InvalidStateError("cannot offline-reset while control state is STOPPING")

            open_inc = conn.execute("SELECT id FROM incidents WHERE terminal_at IS NULL LIMIT 1").fetchone()
            active_lease = conn.execute("SELECT lease_id FROM leases LIMIT 1").fetchone()
            if (open_inc is not None or active_lease is not None) and not confirm_recovery_reset:
                raise InvalidStateError("cannot reset while an incident or lease is active")

            if not skip_docker:
                lab_ops.cleanup_transient_verifiers()
                if not confirm_recovery_reset:
                    quiescent, q_reason = lab_ops.verify_daemon_quiescence(
                        active_slot=ctrl.route.slot if ctrl.route else None,
                        expected_route=ctrl.route,
                    )
                    if not quiescent:
                        raise InvalidStateError(f"daemon not quiescent before reset: {q_reason}")

            cur_route = ctrl.route
            if cur_route is None:
                cur_row = conn.execute(
                    "SELECT route_json FROM route_state WHERE target_id = ?", (config.target_id,)
                ).fetchone()
                if cur_row is None:
                    raise InvalidStateError("route_state missing")
                cur_route = RouteRef.from_wire(cur_row["route_json"].encode("utf-8"))

            new_route = RouteRef(
                target_id=config.target_id,
                slot="A",
                revision_id=config.known_good_artifact.revision_id,
                slot_epoch=cur_route.slot_epoch + 1,
                route_epoch=cur_route.route_epoch + 1,
            )

            if not skip_docker:
                lab_ops.recreate_service("catalog-a", wait_running=True)
                lab_ops.recreate_service("catalog-b", wait_running=True)
                lab_ops.stage_slot(
                    "A",
                    config_obj=load_lab_config(config.baseline_config_path, catalog_host="catalog-a"),
                    pricing_src=None,
                    registry_id=config.known_good_artifact.registry_id,
                )
                lab_ops.stage_slot(
                    "B",
                    config_obj=load_lab_config(config.baseline_config_path, catalog_host="catalog-b"),
                    pricing_src=None,
                    registry_id=config.known_good_artifact.registry_id,
                )
                lab_ops.recreate_service("app-a", wait_running=True)
                lab_ops.recreate_service("app-b", wait_running=True)
                lab_ops.write_route_file(new_route)
                lab_ops.recreate_service("gateway", wait_running=True)
                probe_deadline = time.monotonic() + 12.0
                probe = lab_ops.probe_gateway()
                while time.monotonic() < probe_deadline and (
                    not probe.reachable or not probe.ready_ok or probe.route != new_route
                ):
                    time.sleep(0.2)
                    probe = lab_ops.probe_gateway()
                if not probe.reachable or not probe.ready_ok or probe.route != new_route:
                    raise InvalidStateError(
                        f"gateway did not converge to reset route {new_route.route_epoch}: observed={probe.route}"
                    )
            else:
                lab_ops.write_route_file(new_route)

            if confirm_recovery_reset:
                reconcile_incomplete_work_and_routes(conn, lab_ops, now=stamp)
                broker_store = BrokerStore(conn)
                broker_store.expire_lease(target_id=config.target_id, fence_control=False, force=True, now=stamp)
                for row in conn.execute("SELECT id FROM incidents WHERE terminal_at IS NULL").fetchall():
                    broker_store.terminalize_interrupted_incident(
                        incident_id=row["id"],
                        acknowledged_stop=False,
                        unknown_or_unfinished_active=True,
                        error_code="UNKNOWN_EFFECT",
                        reason="offline operator recovery reset",
                        now=stamp,
                    )

            with write_tx(conn):
                latest_ctrl = conn.execute("SELECT * FROM control_state WHERE id = 1").fetchone()
                new_gen = int(latest_ctrl["generation"]) + 1
                conn.execute(
                    """
                    UPDATE route_state
                    SET slot = ?, revision_id = ?, slot_epoch = ?, route_epoch = ?,
                        route_json = ?, pending_operation = 0, pending_action_id = NULL, updated_at = ?
                    WHERE target_id = ?
                    """,
                    (
                        new_route.slot,
                        new_route.revision_id,
                        new_route.slot_epoch,
                        new_route.route_epoch,
                        new_route.wire_bytes().decode("utf-8"),
                        stamp,
                        config.target_id,
                    ),
                )
                conn.execute(
                    """
                    UPDATE monitor_episodes
                    SET failure_streak = 0, healthy_streak = 0, suppressed = 0,
                        active_incident_id = NULL, updated_at = ?
                    WHERE target_id = ?
                    """,
                    (stamp, config.target_id),
                )
                conn.execute(
                    """
                    UPDATE control_state
                    SET state = 'STOPPED', generation = ?, requested_at = ?, ack_at = ?,
                        reason = 'offline lab reset', reconciled = 1, updated_at = ?
                    WHERE id = 1
                    """,
                    (new_gen, stamp, stamp, stamp),
                )
                append_audit_event(
                    conn,
                    timestamp=stamp,
                    generation=new_gen,
                    event_type="RESET",
                    actor="operator",
                    summary="offline lab reset restored baseline slot A cleanly",
                    sanitized_details={"control_state": "STOPPED"},
                )

            return reader.get_control_snapshot(), new_route
        finally:
            conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpsGuardian operator UDS reset or offline lab reset")
    sub = parser.add_subparsers(dest="mode", required=True)

    uds_p = sub.add_parser("uds", help="Live operator POST /v1/control/reset over UDS")
    uds_p.add_argument("--socket", type=Path, required=True)
    uds_p.add_argument("--operator-token-file", type=Path, required=True)
    uds_p.add_argument("--expected-generation", type=int, required=True)

    off_p = sub.add_parser("offline", help="Offline disposable lab reset under exclusive maintenance.lock")
    off_p.add_argument("--config-json", type=Path, required=True)
    off_p.add_argument("--confirm-recovery-reset", action="store_true")
    off_p.add_argument("--skip-docker", action="store_true")

    args = parser.parse_args(argv)
    if args.mode == "uds":
        token = read_token_file(args.operator_token_file)
        snap = request_operator_reset(
            args.socket,
            operator_token=token,
            expected_generation=args.expected_generation,
        )
        print(snap.wire_bytes().decode("utf-8"))
        return 0

    if args.config_json.is_symlink():
        raise InvalidStateError(f"config file cannot be a symlink: {args.config_json}")
    cfg = BrokerConfig.model_validate_json(args.config_json.read_text(encoding="utf-8"))
    snap, route = offline_reset_lab(
        cfg,
        confirm_recovery_reset=args.confirm_recovery_reset,
        skip_docker=args.skip_docker,
    )
    print(json.dumps({"control": json.loads(snap.wire_bytes()), "route": json.loads(route.wire_bytes())}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
