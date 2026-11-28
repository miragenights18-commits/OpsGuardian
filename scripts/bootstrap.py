"""Operator-only baseline bootstrap and maintenance lock helper (A02b)."""

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
from typing import Iterator
from uuid import uuid4

from lab.fixtures.artifacts import compute_source_sha256, load_and_hash_config
from opsguardian.domain.records import ArtifactRef, BootstrapCheck, RouteRef
from opsguardian.store import (
    BrokerStore,
    apply_migrations,
    bootstrap_target_state,
    connect_sqlite,
    utc_now,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def exclusive_maintenance_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive OS advisory lock for offline bootstrap/setup."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError(f"maintenance lock already held: {lock_path}") from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def write_route_pointer_atomic(route_file: Path, route: RouteRef) -> None:
    """Atomically write broker-owned route JSON file and fsync file and directory."""
    route_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = route_file.with_name(f".{route_file.name}.{os.getpid()}.tmp")
    data = route.wire_bytes() + b"\n"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, route_file)
    dir_fd = os.open(route_file.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def build_baseline_artifact(
    *,
    runtime_digest: str,
    app_dir: Path = REPO_ROOT / "lab" / "application",
    config_path: Path = REPO_ROOT / "lab" / "fixtures" / "config.json",
) -> tuple[ArtifactRef, str]:
    """Compute immutable baseline ArtifactRef from actual source/config and image digest."""
    _, config_sha = load_and_hash_config(config_path)
    source_sha = compute_source_sha256(app_dir)
    from lab.fixtures.artifacts import compute_revision_id

    rev_id = compute_revision_id(
        source_sha256=source_sha, config_sha256=config_sha, runtime_digest=runtime_digest
    )
    return (
        ArtifactRef(
            revision_id=rev_id,
            source_sha256=source_sha,
            config_sha256=config_sha,
            runtime_digest=runtime_digest,
            registry_id="orders-lab-baseline",
        ),
        config_sha,
    )


def bootstrap_namespace(
    *,
    runtime_dir: Path,
    runtime_digest: str,
    session_cap_microusd: int = 5_000_000,
    verifier_output: dict | None = None,
    slot: str = "A",
) -> tuple[RouteRef, BootstrapCheck | None]:
    """Bootstrap SQLite DB, route pointer, and optional BootstrapCheck under maintenance lock."""
    lock_path = runtime_dir / "maintenance.lock"
    db_path = runtime_dir / "opsguardian.db"
    route_file = runtime_dir / "route" / "active_route.json"
    with exclusive_maintenance_lock(lock_path):
        apply_migrations(db_path)
        artifact, config_sha = build_baseline_artifact(runtime_digest=runtime_digest)
        route = RouteRef(
            target_id="orders-lab",
            slot=slot,  # type: ignore[arg-type]
            revision_id=artifact.revision_id,
            slot_epoch=1,
            route_epoch=1,
        )
        conn = connect_sqlite(db_path)
        try:
            existing_target = conn.execute(
                "SELECT target_id FROM targets WHERE target_id = 'orders-lab'"
            ).fetchone()
            if existing_target is None:
                bootstrap_target_state(
                    conn,
                    registry_hash=artifact.revision_id,
                    initial_route=route,
                    session_id=str(uuid4()),
                    session_cap_microusd=session_cap_microusd,
                    initial_state="STOPPED",
                    now=utc_now(),
                )
                write_route_pointer_atomic(route_file, route)
            check: BootstrapCheck | None = None
            if verifier_output is not None:
                check = BootstrapCheck(
                    check_id=str(uuid4()),
                    suite_sha256=verifier_output["suite_sha256"],
                    route=route,
                    assertions=verifier_output["assertions"],
                    started_at=verifier_output["started_at"],
                    completed_at=verifier_output["completed_at"],
                    passed=bool(verifier_output["passed"]),
                    config_sha256=config_sha,
                )
                BrokerStore(conn).record_bootstrap_check(check)
            return route, check
        finally:
            conn.close()
