"""Serve the A07a TEST operator API on loopback."""

import argparse
from pathlib import Path

import uvicorn

from opsguardian.api.app import create_test_app
from runner.config import BrokerConfig
from runner.relay import StopRelay, StopRelayConfig

from .live_agent import _private_token


def main() -> None:
    default_static = Path(__file__).resolve().parents[1] / "dashboard" / "dist"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-json", required=True, type=Path)
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--login-secret-file", required=True, type=Path)
    parser.add_argument("--stop-relay-token-file", required=True, type=Path)
    parser.add_argument("--operator-token-file", type=Path, default=None)
    parser.add_argument("--static-dir", type=Path, default=default_static if default_static.is_dir() else None)
    args = parser.parse_args()
    try:
        config = BrokerConfig.model_validate_json(args.config_json.read_bytes())
        if (
            config.namespace != "opsguardian-test"
            or args.socket.is_symlink()
            or not args.socket.is_socket()
            or args.socket.parent.resolve() != config.runtime_dir.resolve()
        ):
            raise ValueError("invalid TEST namespace or socket")
        relay = StopRelay(StopRelayConfig(args.socket, _private_token(args.stop_relay_token_file)))
        operator_token = _private_token(args.operator_token_file) if args.operator_token_file else None
        app = create_test_app(
            config=config,
            port=args.port,
            login_secret=_private_token(args.login_secret_file),
            relay=relay,
            operator_token=operator_token,
            socket_path=args.socket,
            static_dir=args.static_dir,
        )
    except (OSError, ValueError):
        parser.exit(1, "TEST API refused configuration or credential metadata.\n")
    uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False, proxy_headers=False, limit_concurrency=32)


if __name__ == "__main__":
    main()
