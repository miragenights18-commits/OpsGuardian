"""Trusted digest and immutable source/config snapshot calculations."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil

from lab.application.config import LabConfig, load_lab_config

EXPECTED_APP_FILES = frozenset({"__init__.py", "config.py", "pricing.py", "server.py"})
_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def canonical_json_bytes(value: object) -> bytes:
    """Serialize canonical UTF-8 JSON with sorted keys and compact separators."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def canonical_sha256(value: object) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def compute_config_sha256(config: LabConfig) -> str:
    """Compute canonical configuration SHA-256 from validated config fields."""
    return canonical_sha256(config.canonical_config_dict())


def compute_source_sha256(
    snapshot_dir: Path,
    *,
    allowed_files: frozenset[str] = EXPECTED_APP_FILES,
) -> str:
    """Compute canonical source manifest SHA-256 over a trusted app snapshot directory.

    Rejects symlinks, directory traversal, subdirectories, and unexpected files.
    """
    if not snapshot_dir.is_dir() or snapshot_dir.is_symlink():
        raise ValueError(f"invalid snapshot directory: {snapshot_dir}")
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in sorted(snapshot_dir.iterdir(), key=lambda p: p.name):
        if entry.name == "__pycache__":
            continue
        if entry.is_symlink() or not entry.is_file():
            raise ValueError(f"non-regular or symlink entry rejected: {entry}")
        if entry.name not in allowed_files:
            raise ValueError(f"unexpected file in snapshot: {entry.name}")
        file_sha = hashlib.sha256(entry.read_bytes()).hexdigest()
        entries.append({"path": entry.name, "sha256": file_sha})
        seen.add(entry.name)
    if seen != allowed_files:
        missing = sorted(allowed_files - seen)
        raise ValueError(f"snapshot missing required files: {missing}")
    entries.sort(key=lambda item: item["path"])
    return canonical_sha256({"files": entries})


def stage_app_snapshot(
    base_app_dir: Path,
    target_dir: Path,
    *,
    override_files: dict[str, Path] | None = None,
) -> Path:
    """Stage an immutable application snapshot directory without symlinks."""
    if target_dir.is_symlink():
        raise ValueError("snapshot destination cannot be a symlink")
    target_dir.mkdir(parents=True, exist_ok=True)
    overrides = override_files or {}
    for key in overrides:
        if key not in EXPECTED_APP_FILES:
            raise ValueError(f"unexpected override file: {key}")
    for name in sorted(EXPECTED_APP_FILES):
        src = overrides.get(name, base_app_dir / name)
        if src.is_symlink() or not src.is_file():
            raise ValueError(f"invalid source file: {src}")
        with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
            fd = os.open(target_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as destination:
                shutil.copyfileobj(source, destination)
                if name == "pricing.py":
                    # Compose mounts this inode directly into the unprivileged app.
                    os.fchmod(destination.fileno(), 0o644)
    compute_source_sha256(target_dir)
    return target_dir


def compute_revision_id(
    *, source_sha256: str, config_sha256: str, runtime_digest: str
) -> str:
    """Compute revision_id from source, config, and real OCI image digest."""
    if not _OCI_DIGEST_RE.fullmatch(runtime_digest):
        raise ValueError("runtime_digest must be a real 'sha256:<64hex>' OCI image digest")
    return canonical_sha256(
        {
            "source_sha256": source_sha256,
            "config_sha256": config_sha256,
            "runtime_digest": runtime_digest,
        }
    )


def load_and_hash_config(config_path: Path) -> tuple[LabConfig, str]:
    """Load validated config and return (config, config_sha256)."""
    cfg = load_lab_config(config_path)
    return cfg, compute_config_sha256(cfg)
