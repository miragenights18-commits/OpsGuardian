"""Operator CLI to inject bounded faults solely via the broker UDS protocol (A03b)."""

import argparse
import os
from pathlib import Path
import time
from uuid import uuid4

from opsguardian.domain.broker import FaultRequest, OperatorReceipt, Scenario
from opsguardian.runner_client import RunnerClient


def inject_fault_via_broker(
    *,
    socket_path: Path,
    operator_token: str,
    scenario: Scenario,
    operation_id: str | None = None,
    poll_timeout_s: float = 30.0,
) -> OperatorReceipt:
    """Request broker-mediated fault injection using the operator credential."""
    op_id = operation_id or str(uuid4())
    with RunnerClient(socket_path, token=operator_token, timeout_s=poll_timeout_s) as client:
        ctrl = client.get_control()
        if ctrl.route is None:
            raise RuntimeError("broker control snapshot missing authoritative route")
        req = FaultRequest(
            protocol_version="2.3",
            operation_id=op_id,
            expected_generation=ctrl.generation,
            expected_route=ctrl.route,
            scenario=scenario,
        )
        _, resp = client.operator_fault(req)
        if isinstance(resp, OperatorReceipt):
            return resp
        deadline = time.monotonic() + poll_timeout_s
        while time.monotonic() < deadline:
            rec = client.get_operator_receipt(op_id)
            if rec.phase not in ("ACCEPTED", "RUNNING"):
                return rec
            time.sleep(0.25)
        return client.get_operator_receipt(op_id)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inject a synthetic lab fault through the broker UDS API")
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--scenario", required=True, choices=("config", "dependency", "regression", "compound"))
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--operation-id")
    args = parser.parse_args(argv)

    token = ""
    if args.token_file is not None:
        token = args.token_file.read_text(encoding="utf-8").strip()
    else:
        token = os.environ.get("OPSGUARDIAN_OPERATOR_TOKEN", "").strip()
    if not token:
        raise SystemExit("operator credential required via --token-file or OPSGUARDIAN_OPERATOR_TOKEN")

    receipt = inject_fault_via_broker(
        socket_path=args.socket,
        operator_token=token,
        scenario=args.scenario,
        operation_id=args.operation_id,
    )
    print(receipt.wire_bytes().decode("utf-8"))
    return 0 if receipt.phase == "FINISHED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
