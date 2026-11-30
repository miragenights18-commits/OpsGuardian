"""Typed broker configuration, safe path guards, and durable slot/resource ledger (A03b)."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from lab.verifier.suite import compute_suite_sha256
from opsguardian.domain.records import ArtifactRef
from opsguardian.domain.wire import Slot, Target

_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_NET_PREFIX_RE = re.compile(r"^(?:1[0-9]{2}|[1-9]?[0-9]|2[0-4][0-9]|25[0-5])\.(?:1[0-9]{2}|[1-9]?[0-9]|2[0-4][0-9]|25[0-5])$")


def ensure_safe_subpath(root: Path, target: Path, *, allow_root: bool = False) -> Path:
    """Resolve target safely under root and reject any symlink traversal."""
    if not root.exists():
        raise ValueError(f"root directory does not exist: {root}")
    if root.is_symlink():
        raise ValueError(f"root directory cannot be a symlink: {root}")
    root_resolved = root.resolve(strict=True)

    probe = root
    try:
        rel = target.relative_to(root)
    except ValueError:
        rel = target.resolve().relative_to(root_resolved)
    for part in rel.parts:
        probe = probe / part
        if probe.is_symlink():
            raise ValueError(f"symlink rejected in safe path: {probe}")
    if not allow_root and target.resolve() == root_resolved:
        raise ValueError("target path cannot equal root directory")
    if not target.resolve().is_relative_to(root_resolved):
        raise ValueError(f"path escapes root boundary: {target}")
    return target


def write_bytes_atomic(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write regular file bytes with file and directory fsync."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError(f"refusing atomic write through symlink: {path}")
    fd, tmp_path = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class BrokerConfig(BaseModel):
    """Validated immutable configuration for the trusted broker executor."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_id: Target = "orders-lab"
    namespace: Literal["opsguardian-live", "opsguardian-test"] = "opsguardian-test"
    net_prefix: str = "172.30"
    gateway_port: int = Field(default=18081, ge=1024, le=65535)
    compose_file: Path
    runtime_dir: Path
    base_app_dir: Path
    baseline_config_path: Path
    fault_fixtures_dir: Path
    app_runtime_digest: str
    known_good_artifact: ArtifactRef
    expected_suite_sha256: str = Field(default_factory=compute_suite_sha256)
    docker_timeout_s: float = Field(default=30.0, gt=1.0, le=120.0)
    verify_timeout_s: float = Field(default=60.0, gt=5.0, le=120.0)
    gateway_timeout_s: float = Field(default=2.0, gt=0.2, le=10.0)
    lease_seconds: int = Field(default=10, ge=5, le=60)

    @field_validator("net_prefix")
    @classmethod
    def _check_net_prefix(cls, value: str) -> str:
        if not _NET_PREFIX_RE.fullmatch(value):
            raise ValueError(f"invalid Docker subnet prefix: {value}")
        return value

    @field_validator("app_runtime_digest")
    @classmethod
    def _check_digest(cls, value: str) -> str:
        if not _OCI_DIGEST_RE.fullmatch(value):
            raise ValueError("app_runtime_digest must match sha256:<64hex>")
        return value

    @field_validator("expected_suite_sha256")
    @classmethod
    def _check_suite_sha(cls, value: str) -> str:
        if not _SHA_RE.fullmatch(value):
            raise ValueError("expected_suite_sha256 must be 64 hex chars")
        return value

    @field_validator("compose_file", "base_app_dir", "baseline_config_path", "fault_fixtures_dir")
    @classmethod
    def _check_existing_path(cls, value: Path) -> Path:
        if value.is_symlink() or not value.exists():
            raise ValueError(f"missing or symlinked config path: {value}")
        return value.resolve()

    @property
    def db_path(self) -> Path:
        return self.runtime_dir / "opsguardian.db"

    @property
    def route_dir(self) -> Path:
        return self.runtime_dir / "route"

    @property
    def route_file(self) -> Path:
        return self.route_dir / "active_route.json"

    @property
    def slots_dir(self) -> Path:
        return self.runtime_dir / "slots"

    @property
    def artifacts_dir(self) -> Path:
        return self.runtime_dir / "artifacts"

    @property
    def journal_file(self) -> Path:
        return self.runtime_dir / "broker_journal.json"

    @property
    def gateway_url(self) -> str:
        return f"http://127.0.0.1:{self.gateway_port}"

    def slot_config_path(self, slot: Slot) -> Path:
        return self.slots_dir / slot / "config.json"

    def slot_app_dir(self, slot: Slot) -> Path:
        return self.slots_dir / slot / "app"

    def slot_pricing_path(self, slot: Slot) -> Path:
        return self.slot_app_dir(slot) / "pricing.py"


@dataclass(frozen=True)
class SlotRuntimeRecord:
    """Private broker metadata for a slot's staged artifact and containers."""

    slot: Slot
    slot_epoch: int
    revision_id: str
    app_container_id: str | None = None
    app_started_at: str | None = None
    catalog_container_id: str | None = None
    catalog_started_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "slot_epoch": self.slot_epoch,
            "revision_id": self.revision_id,
            "app_container_id": self.app_container_id,
            "app_started_at": self.app_started_at,
            "catalog_container_id": self.catalog_container_id,
            "catalog_started_at": self.catalog_started_at,
        }


class BrokerResourceJournal:
    """Atomic broker-owned journal tracking monotonic slot epochs and container IDs."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError(f"invalid broker resource journal: {self.path}")
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("corrupted broker resource journal")
        return raw

    def get_slot(self, slot: Slot) -> dict[str, Any] | None:
        data = self.load()
        entry = data.get(slot)
        return entry if isinstance(entry, dict) else None

    def save_slot(self, record: SlotRuntimeRecord) -> None:
        data = self.load()
        data[record.slot] = record.to_dict()
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
        write_bytes_atomic(self.path, encoded, mode=0o600)
