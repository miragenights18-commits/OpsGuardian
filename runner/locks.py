"""OS advisory file locks for maintenance, broker, and controller exclusiveness."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import errno
import fcntl
import os
from pathlib import Path


class LockError(RuntimeError):
    """Raised when a required advisory file lock cannot be acquired."""


class AdvisoryFileLock:
    """Non-blocking OS advisory flock wrapper (shared or exclusive)."""

    def __init__(self, lock_path: Path, *, exclusive: bool, role_label: str = "") -> None:
        self.lock_path = Path(lock_path)
        self.exclusive = exclusive
        self.role_label = role_label
        self._fd: int | None = None

    def acquire(self) -> None:
        if self._fd is not None:
            return
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR
        fd = os.open(self.lock_path, flags, 0o600)
        mode = fcntl.LOCK_EX if self.exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                kind = "exclusive" if self.exclusive else "shared"
                label = f" ({self.role_label})" if self.role_label else ""
                raise LockError(f"failed to acquire {kind} lock{label}: {self.lock_path}") from exc
            raise
        if self.exclusive:
            os.ftruncate(fd, 0)
            os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            os.fsync(fd)
        self._fd = fd

    def release(self) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self) -> "AdvisoryFileLock":
        self.acquire()
        return self

    def __exit__(self, *_: object) -> None:
        self.release()


@contextmanager
def maintenance_lock(lock_dir: Path, *, exclusive: bool) -> Iterator[AdvisoryFileLock]:
    """Acquire maintenance.lock exclusively (bootstrap/reset) or shared (runtime)."""
    lock = AdvisoryFileLock(
        Path(lock_dir) / "maintenance.lock",
        exclusive=exclusive,
        role_label="maintenance",
    )
    with lock:
        yield lock


@contextmanager
def acquire_broker_locks(lock_dir: Path) -> Iterator[tuple[AdvisoryFileLock, AdvisoryFileLock]]:
    """Hold shared maintenance.lock and exclusive broker.lock for broker runtime."""
    base = Path(lock_dir)
    with ExitStack() as stack:
        maint = stack.enter_context(
            AdvisoryFileLock(base / "maintenance.lock", exclusive=False, role_label="broker-shared-maint")
        )
        broker = stack.enter_context(
            AdvisoryFileLock(base / "broker.lock", exclusive=True, role_label="broker")
        )
        yield maint, broker


@contextmanager
def acquire_controller_locks(lock_dir: Path) -> Iterator[tuple[AdvisoryFileLock, AdvisoryFileLock]]:
    """Hold shared maintenance.lock and exclusive controller.lock for controller runtime."""
    base = Path(lock_dir)
    with ExitStack() as stack:
        maint = stack.enter_context(
            AdvisoryFileLock(base / "maintenance.lock", exclusive=False, role_label="controller-shared-maint")
        )
        controller = stack.enter_context(
            AdvisoryFileLock(base / "controller.lock", exclusive=True, role_label="controller")
        )
        yield maint, controller
