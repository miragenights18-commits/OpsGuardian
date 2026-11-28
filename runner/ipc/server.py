"""Unix-domain socket server helper for the trusted broker (no TCP listener).

Trust boundary note (CONTRACTS §10.2): when the control plane and broker run under
the same local UID, role tokens provide logical separation rather than OS-level
isolation against a compromised host process. Bind socket inside a private 0700
directory with socket permissions 0600 (or 0660 for dedicated trusted group).
"""

import os
from pathlib import Path
import socket
import threading

import uvicorn

from .app import create_broker_app
from .auth import BrokerCredentials
from .service import BrokerProtocolService


def prepare_uds_socket(socket_path: Path, *, mode: int = 0o600) -> socket.socket:
    """Create and bind a private Unix-domain stream socket with restricted permissions."""
    if socket_path.is_symlink():
        raise ValueError(f"socket path cannot be a symlink: {socket_path}")
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(socket_path.parent, 0o700)
    if socket_path.exists():
        socket_path.unlink()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(str(socket_path))
    os.chmod(socket_path, mode)
    sock.listen(64)
    return sock


class UdsBrokerServer:
    """Managed Uvicorn UDS server for local protocol integration testing."""

    def __init__(
        self,
        socket_path: Path,
        service: BrokerProtocolService,
        credentials: BrokerCredentials,
    ) -> None:
        self.socket_path = socket_path
        self._sock = prepare_uds_socket(socket_path)
        app = create_broker_app(service, credentials)
        config = uvicorn.Config(
            app,
            log_level="critical",
            access_log=False,
        )
        self._server = uvicorn.Server(config)
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._server.run,
            kwargs={"sockets": [self._sock]},
            daemon=True,
        )
        self._thread.start()
        while not self._server.started and self._thread.is_alive():
            threading.Event().wait(0.01)

    def stop(self) -> None:
        self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        try:
            self._sock.close()
        except OSError:
            pass
        if self.socket_path.exists():
            try:
                self.socket_path.unlink()
            except OSError:
                pass

    def __enter__(self) -> "UdsBrokerServer":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()
