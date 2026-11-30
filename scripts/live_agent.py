"""Operator entry points for the isolated, explicitly authorized free-only LIVE run."""

import argparse
from contextlib import closing
from datetime import datetime
import json
import os
from pathlib import Path
import signal
import stat
import sqlite3
import subprocess
import threading
import time
from uuid import uuid4

from lab.application.config import load_lab_config
from lab.verifier.suite import validate_verifier_output
from opsguardian.agent.attestation import MAX_ATTESTATION_AGE, FreeTierAttestation, key_fingerprint, save_attestation
from opsguardian.agent.controller import IncidentController
from opsguardian.agent.gemini_response import MODEL_ID
from opsguardian.agent.live_provider import LiveJournal, LiveProvider
from opsguardian.domain.records import BootstrapCheck
from opsguardian.monitor import GatewayProber, IncidentLifecycleCoordinator, MonitorConfig, MonitorLifecycleConfig
from opsguardian.policy.engine import PolicyConfig
from opsguardian.store import BrokerStore, StoreReader, connect_sqlite
from opsguardian.store.db import utc_now
from runner.config import BrokerConfig
from runner.lab_ops import LabDockerOps, SubprocessTracker, _minimal_compose_env
from runner.locks import acquire_controller_locks, maintenance_lock

from .bootstrap import bootstrap_namespace, build_baseline_artifact

ROOT = Path(__file__).resolve().parents[1]


def _config(path: Path) -> BrokerConfig:
    config = BrokerConfig.model_validate_json(path.read_bytes())
    if config.namespace != "opsguardian-live" or config.compose_file.resolve() != ROOT / "compose.yaml":
        raise ValueError("config must identify the isolated OpsGuardian LIVE lab")
    if config.runtime_dir.is_symlink() or not config.runtime_dir.is_absolute():
        raise ValueError("LIVE requires a dedicated absolute runtime directory")
    return config


def _private_token(path: Path) -> str:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("credential file must be private and owner-controlled")
        raw = handle.read(4097)
    if len(raw) > 4096:
        raise ValueError("invalid credential file")
    token = raw.decode("ascii").strip()
    if len(token) < 16 or any(not char.isprintable() or char.isspace() for char in token):
        raise ValueError("invalid credential file")
    return token


def _session(conn) -> str:
    rows = conn.execute("SELECT session_id, session_cap_microusd FROM usage_budget").fetchall()
    if len(rows) != 1 or rows[0]["session_cap_microusd"] != 1_000_000:
        raise ValueError("LIVE requires the original one-million-micro-USD budget session")
    return rows[0]["session_id"]


def _bootstrap(config: BrokerConfig) -> None:
    config.runtime_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    if config.db_path.exists():
        raise ValueError("existing runtime must be inspected and must not be bootstrapped again")
    route, _ = bootstrap_namespace(
        runtime_dir=config.runtime_dir, runtime_digest=config.app_runtime_digest,
        session_cap_microusd=1_000_000,
    )
    if route.revision_id != config.known_good_artifact.revision_id:
        raise ValueError("baseline artifact differs from configured trusted revision")
    lab = LabDockerOps(config, tracker=SubprocessTracker())
    with maintenance_lock(config.runtime_dir, exclusive=True):
        for slot, catalog in (("A", "catalog-a"), ("B", "catalog-b")):
            staged = lab.stage_slot(slot, config_obj=load_lab_config(config.baseline_config_path, catalog_host=catalog))
            if staged.revision_id != route.revision_id:
                raise ValueError("staged revision does not match trusted baseline")
        subprocess.run(
            ["docker", "compose", "-p", config.namespace, "-f", str(config.compose_file),
             "up", "-d", "--no-build", "--pull", "never"],
            env=_minimal_compose_env(config), timeout=60, check=True,
        )
        until = time.monotonic() + 15
        while not lab.probe_gateway().functional_ok:
            if time.monotonic() >= until:
                raise ValueError("bootstrapped gateway did not become healthy")
            time.sleep(0.2)
        rc, output, timed_out = lab.run_verifier(subject="active", expected_route=route)
        result = validate_verifier_output(
            output.encode(), expected_suite_sha256=config.expected_suite_sha256,
            expected_subject="active", expected_route=route,
        )
        if timed_out or rc or result["passed"] is not True or result["suite_sha256"] != config.expected_suite_sha256:
            raise ValueError("trusted baseline verification did not pass")
        with closing(connect_sqlite(config.db_path)) as conn:
            BrokerStore(conn).record_bootstrap_check(BootstrapCheck(
                check_id=str(uuid4()), suite_sha256=result["suite_sha256"], route=route,
                assertions=result["assertions"], started_at=result["started_at"],
                completed_at=result["completed_at"], passed=True,
                config_sha256=config.known_good_artifact.config_sha256,
            ))


def _run(config: BrokerConfig, args) -> int:
    if not config.db_path.is_file():
        raise ValueError("bootstrap the budget session before LIVE startup")
    stop = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    with acquire_controller_locks(config.runtime_dir), closing(connect_sqlite(config.db_path)) as conn:
        session = _session(conn)
        key = _private_token(args.key_file)
        worker = _private_token(args.worker_token_file)
        journal_path = config.runtime_dir / "gemini-live-journal.db"
        if not journal_path.is_file() and conn.execute(
            "SELECT 1 FROM usage_reservations WHERE session_id = ? LIMIT 1", (session,)
        ).fetchone():
            raise ValueError("previously used LIVE session requires its original journal")
        provider = LiveProvider(
            journal=LiveJournal(journal_path, session),
            key=key, project=args.project_number,
            attestation=config.runtime_dir / "gemini-attestation.json",
        )
        provider.validate_attestation()
        provider.journal.validate_session()
        policy = PolicyConfig(
            policy_version="1", expected_suite_sha256=config.expected_suite_sha256,
            known_good_artifact=config.known_good_artifact,
        )
        controller = IncidentController(
            conn, args.socket, worker, policy, session, provider=provider, mode="LIVE", stop_event=stop,
            redactions=(key, worker),
        )
        prober = GatewayProber(
            MonitorConfig(gateway_base_url=f"http://127.0.0.1:{config.gateway_port}"),
            broker_socket_path=args.socket, worker_token=worker,
        )
        monitor = IncidentLifecycleCoordinator(
            conn, prober, policy, MonitorLifecycleConfig(broker_socket_path=args.socket),
            worker_token=worker, on_handoff=controller, stop_event=stop,
        )
        monitor.verify_startup_baseline()
        while not stop.is_set():
            provider.validate_attestation()
            result = monitor.poll_once()
            if result.opened_incident is not None:
                incident = StoreReader(conn).get_incident(result.opened_incident.id)
                print(json.dumps({"incident_id": incident.id, "state": incident.state, "mode": "LIVE"}))
                return 0 if incident.state == "RESOLVED" else 1
            stop.wait(prober.config.poll_interval_s)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-json", required=True, type=Path)
    actions = parser.add_subparsers(dest="command", required=True)
    configure = actions.add_parser("configure", help="Create a non-secret LIVE lab configuration")
    configure.add_argument("--runtime-dir", required=True, type=Path)
    configure.add_argument("--runtime-image-id", required=True)
    configure.add_argument("--net-prefix", required=True)
    configure.add_argument("--gateway-port", required=True, type=int)
    actions.add_parser("bootstrap", help="Operator-only local Docker setup; no provider calls")
    attest = actions.add_parser("attest", help="Record an operator-checked billing-disabled session")
    run = actions.add_parser("run", help="Wait for one incident and send eligible CountTokens/Interactions requests")
    for command in (attest, run):
        command.add_argument("--project-number", required=True)
        command.add_argument("--key-file", required=True, type=Path)
    attest.add_argument("--confirm-billing-disabled-free-tier", action="store_true", required=True)
    for field in ("rpm", "tpm", "rpd", "count-remaining", "generation-remaining"):
        attest.add_argument(f"--{field}", required=True, type=int)
    run.add_argument("--authorize-free-run", action="store_true", required=True)
    run.add_argument("--socket", required=True, type=Path)
    run.add_argument("--worker-token-file", required=True, type=Path)
    evidence = actions.add_parser("evidence", help="Read local broker outcome and verification evidence")
    evidence.add_argument("--incident", required=True)
    actions.add_parser("cleanup", help="Operator-only teardown of the configured LIVE Compose lab")
    args = parser.parse_args(argv)
    refusal = "Check the LIVE configuration and runtime path."

    try:
        if args.command == "configure":
            baseline, _ = build_baseline_artifact(runtime_digest=args.runtime_image_id)
            config = BrokerConfig(
                namespace="opsguardian-live", net_prefix=args.net_prefix, gateway_port=args.gateway_port,
                compose_file=ROOT / "compose.yaml", runtime_dir=args.runtime_dir,
                base_app_dir=ROOT / "lab" / "application", baseline_config_path=ROOT / "lab" / "fixtures" / "config.json",
                fault_fixtures_dir=ROOT / "lab" / "fault_fixtures", app_runtime_digest=args.runtime_image_id,
                known_good_artifact=baseline,
            )
            if not config.runtime_dir.is_absolute() or config.runtime_dir.is_symlink():
                raise ValueError("LIVE requires a dedicated absolute runtime directory")
            with args.config_json.open("x") as handle:
                handle.write(config.model_dump_json(indent=2) + "\n")
            return 0
        config = _config(args.config_json)
        if args.command == "bootstrap":
            _bootstrap(config)
        elif args.command == "run":
            if (args.socket.parent.resolve() != config.runtime_dir.resolve()
                    or args.socket.is_symlink() or not args.socket.is_socket()):
                raise ValueError("broker socket must belong to the configured LIVE runtime")
            return _run(config, args)
        elif args.command == "attest":
            refusal = "Bootstrap the budget session before recording attestation."
            if not config.db_path.is_file():
                raise ValueError("bootstrap the budget session before recording attestation")
            refusal = "Could not acquire the controller lock. Check for an active controller and runtime permissions."
            with acquire_controller_locks(config.runtime_dir):
                refusal = "Could not read the original LIVE budget session."
                with closing(sqlite3.connect(config.db_path.as_uri() + "?mode=ro", uri=True)) as conn:
                    conn.row_factory = sqlite3.Row
                    session = _session(conn)
                refusal = "Use an owner-only regular key file containing a single valid replacement Gemini key."
                fingerprint = key_fingerprint(_private_token(args.key_file))
                checked_at = utc_now()
                expires_at = (datetime.fromisoformat(checked_at) + MAX_ATTESTATION_AGE).isoformat(
                    timespec="milliseconds"
                ).replace("+00:00", "Z")
                refusal = "Check the project number, quota limits, and one-pair request allowance."
                attestation = FreeTierAttestation(
                    project_number=args.project_number, session_id=session, model_id=MODEL_ID,
                    key_fingerprint=fingerprint,
                    tier="standard-free", billing_disabled=True, prepaid_credits=False,
                    quota_checked_at=checked_at, expires_at=expires_at,
                    quota_requests_per_minute=args.rpm, quota_input_tokens_per_minute=args.tpm,
                    quota_requests_per_day=args.rpd, remaining_count_requests=args.count_remaining,
                    remaining_generation_requests=args.generation_remaining,
                )
                refusal = "Could not save the attestation. Check runtime permissions and whether an attestation already exists."
                save_attestation(config.runtime_dir / "gemini-attestation.json", attestation)
            print("Free-tier attestation saved for the current session (valid for 15 minutes).")
        elif args.command == "evidence":
            if not config.db_path.is_file():
                raise ValueError("bootstrap the budget session before reading evidence")
            with closing(connect_sqlite(config.db_path)) as conn:
                reader = StoreReader(conn)
                detail = reader.get_incident_detail(args.incident)
                session = _session(conn)
                budget = reader.get_budget_summary(session)
                reservations = conn.execute(
                    "SELECT reservation_id FROM usage_reservations WHERE session_id = ? AND incident_id = ?",
                    (session, detail.incident.id),
                ).fetchall()
                journal_path = config.runtime_dir / "gemini-live-journal.db"
                measurements = []
                if journal_path.is_file():
                    with closing(sqlite3.connect(journal_path.as_uri() + "?mode=ro", uri=True)) as journal:
                        journal.row_factory = sqlite3.Row
                        for reservation in reservations:
                            measured = journal.execute(
                                """SELECT digest, counted_at, sent_at, measured, outcome, prompt, visible, thought, overrun
                                   FROM requests WHERE session = ? AND reservation = ?""",
                                (session, reservation["reservation_id"]),
                            ).fetchone()
                            if measured is not None:
                                measurements.append(dict(measured))
                print(json.dumps({
                    "incident": detail.incident.model_dump(mode="json", exclude_unset=True),
                    "decisions": [
                        {"decision_id": item.decision_id, "model_id": item.model_id, "action": item.action.name,
                         "evidence_ids": item.evidence_ids, "created_at": item.created_at}
                        for item in detail.decisions
                    ],
                    "actions": [
                        {"action_id": item.action_id, "operation": item.operation, "phase": item.phase}
                        for item in detail.actions
                    ],
                    "verification": [item.model_dump(mode="json", exclude_unset=True) for item in detail.verifications],
                    "report": detail.report.model_dump(mode="json") if detail.report else None,
                    "reference_budget": budget.model_dump(mode="json"),
                    "provider_measurements": measurements,
                    "invoice_status": "unverified",
                }))
        else:
            with maintenance_lock(config.runtime_dir, exclusive=True), closing(connect_sqlite(config.db_path)) as conn:
                if StoreReader(conn).get_control_snapshot().state != "STOPPED":
                    raise ValueError("STOP must be acknowledged before teardown")
                subprocess.run(
                    ["docker", "compose", "-p", config.namespace, "-f", str(config.compose_file), "down"],
                    env=_minimal_compose_env(config), timeout=60, check=True,
                )
        return 0
    except Exception:
        # Configuration and provider libraries may include credentials in errors.
        if args.command == "attest":
            parser.exit(1, f"OpsGuardian refused LIVE attestation. {refusal}\n")
        parser.exit(1, "OpsGuardian refused the LIVE operation. Check local lab readiness, quota and authorization.\n")


if __name__ == "__main__":
    raise SystemExit(main())
