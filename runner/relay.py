"""Independent STOP relay client and standalone process entrypoint (A06a)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import signal
import sys
import time

from opsguardian.domain.api import ControlObservation, HealthResponse
from opsguardian.domain.broker import ControlSnapshot, StopRequest
from opsguardian.runner_client import RunnerClient, observe_runner_health_and_control


@dataclass(frozen=True)
class StopRelayConfig:
    """Least-privilege configuration holding only the stop_relay token."""

    socket_path: Path
    stop_relay_token: str
    timeout_s: float = 2.0


class StopRelay:
    """Independent STOP relay holding ONLY stop_relay credentials (never worker/operator tokens)."""

    def __init__(self, config: StopRelayConfig) -> None:
        self._config = config

    def get_control(self) -> ControlSnapshot:
        with RunnerClient(
            self._config.socket_path,
            token=self._config.stop_relay_token,
            timeout_s=self._config.timeout_s,
        ) as client:
            return client.get_control()

    def request_stop(
        self,
        *,
        wait_for_ack: bool = False,
        wait_timeout_s: float = 2.0,
        poll_interval_s: float = 0.05,
    ) -> tuple[int, ControlSnapshot]:
        with RunnerClient(
            self._config.socket_path,
            token=self._config.stop_relay_token,
            timeout_s=self._config.timeout_s,
        ) as client:
            status, snap = client.stop(StopRequest(protocol_version="2.3"))
            if not wait_for_ack or snap.state in ("STOPPED", "RECOVERY_REQUIRED"):
                return status, snap
            deadline = time.monotonic() + wait_timeout_s
            while time.monotonic() < deadline:
                snap = client.get_control()
                if snap.state in ("STOPPED", "RECOVERY_REQUIRED"):
                    return status, snap
                time.sleep(poll_interval_s)
            return status, snap

    def observe_health_and_control(self) -> tuple[HealthResponse, ControlObservation]:
        return observe_runner_health_and_control(
            self._config.socket_path,
            token=self._config.stop_relay_token,
            timeout_s=self._config.timeout_s,
        )


def read_token_file(path: Path) -> str:
    """Load a single bearer secret from a protected local file without logging it."""
    token = path.read_text(encoding="utf-8").strip()
    if len(token) < 16 or any(ch.isspace() for ch in token):
        raise ValueError(f"invalid bearer token in {path}")
    return token


def install_stop_signal_handlers(relay: StopRelay, *, signals: tuple[int, ...] = (signal.SIGTERM, signal.SIGINT)) -> None:
    """Trigger STOP on OS termination signals (SIGINT/SIGTERM)."""

    def _on_signal(_signum: int, _frame: object) -> None:
        try:
            relay.request_stop(wait_for_ack=False)
        except Exception:
            pass

    for sig in signals:
        signal.signal(sig, _on_signal)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpsGuardian independent STOP relay CLI")
    parser.add_argument("--socket", type=Path, required=True, help="Broker UDS socket path")
    parser.add_argument("--token-file", type=Path, required=True, help="File containing stop_relay bearer token")
    parser.add_argument("--action", choices=("stop", "status", "health"), default="stop")
    parser.add_argument("--wait-ack", action="store_true", help="Poll until STOPPED/RECOVERY_REQUIRED or timeout")
    parser.add_argument("--wait-timeout", type=float, default=2.0, help="Seconds to wait for STOP ACK")
    args = parser.parse_args(argv)

    token = read_token_file(args.token_file)
    relay = StopRelay(StopRelayConfig(socket_path=args.socket, stop_relay_token=token))
    if args.action == "stop":
        status, snap = relay.request_stop(wait_for_ack=args.wait_ack, wait_timeout_s=args.wait_timeout)
        print(json.dumps({"http_status": status, "control": json.loads(snap.wire_bytes())}))
        return 0 if snap.state in ("STOPPING", "STOPPED") else 2
    if args.action == "status":
        snap = relay.get_control()
        print(snap.wire_bytes().decode("utf-8"))
        return 0
    health, ctrl = relay.observe_health_and_control()
    print(json.dumps({"health": json.loads(health.wire_bytes()), "control": json.loads(ctrl.wire_bytes())}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
