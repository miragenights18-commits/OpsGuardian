"""SQLite connection, migration, and short-transaction primitives."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sqlite3
from typing import Iterator

from .errors import AuditUnavailableError, SchemaMismatchError

EXPECTED_SCHEMA_VERSION = 1
DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "migrations"


def utc_now() -> str:
    """Return a canonical v2.3 millisecond-precision UTC timestamp."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def parse_utc_ms(stamp: str) -> int:
    """Parse canonical millisecond UTC string into integer epoch milliseconds."""
    dt = datetime.fromisoformat(stamp)
    seconds = int(dt.timestamp())
    return seconds * 1000 + dt.microsecond // 1000


def _migration_files(migrations_dir: Path) -> list[tuple[int, str, Path, str]]:
    if not migrations_dir.is_dir():
        raise SchemaMismatchError(f"migrations directory missing: {migrations_dir}")
    entries: list[tuple[int, str, Path, str]] = []
    for path in sorted(migrations_dir.glob("*.sql")):
        prefix, _, rest = path.name.partition("_")
        if not prefix.isdigit() or not rest:
            raise SchemaMismatchError(f"invalid migration filename: {path.name}")
        version = int(prefix)
        sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append((version, path.name, path, sha256))
    if not entries:
        raise SchemaMismatchError("no migration files found")
    versions = [version for version, _, _, _ in entries]
    if len(set(versions)) != len(versions):
        raise SchemaMismatchError("duplicate migration version")
    return entries


def connect_sqlite(db_path: str | Path, *, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
    """Open a SQLite connection configured for WAL, foreign keys, and FULL sync."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(path),
        timeout=busy_timeout_ms / 1000.0,
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        conn.execute("PRAGMA foreign_keys = ON")
        journal_mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if str(journal_mode).lower() != "wal":
            raise AuditUnavailableError(f"failed to enable WAL mode: {journal_mode}")
        conn.execute("PRAGMA synchronous = FULL")
    except Exception:
        conn.close()
        raise
    return conn


@contextmanager
def write_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a short serialized write transaction; never perform external I/O inside."""
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error as exc:
        raise AuditUnavailableError(f"failed to begin write transaction: {exc}") from exc
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


@contextmanager
def read_tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a short consistent read transaction."""
    try:
        conn.execute("BEGIN DEFERRED")
    except sqlite3.Error as exc:
        raise AuditUnavailableError(f"failed to begin read transaction: {exc}") from exc
    try:
        yield conn
    finally:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass


def apply_migrations(
    db_path: str | Path,
    *,
    migrations_dir: Path = DEFAULT_MIGRATIONS_DIR,
    applied_at: str | None = None,
) -> int:
    """Bootstrap or upgrade the SQLite database to the current schema version."""
    migrations = _migration_files(migrations_dir)
    stamp = applied_at or utc_now()
    conn = connect_sqlite(db_path)
    try:
        with write_tx(conn):
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
            applied = {
                row["version"]: (row["name"], row["sha256"])
                for row in conn.execute("SELECT version, name, sha256 FROM schema_migrations").fetchall()
            }
            for version, name, path, sha256 in migrations:
                if version in applied:
                    prev_name, prev_sha = applied[version]
                    if (prev_name, prev_sha) != (name, sha256):
                        raise SchemaMismatchError(
                            f"migration {version} checksum mismatch: {prev_sha} != {sha256}"
                        )
                    continue
                sql = path.read_text(encoding="utf-8")
                # executescript commits implicitly in sqlite3, so run statements sequentially within write_tx
                for statement in _split_sql_statements(sql):
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, sha256, applied_at) VALUES (?, ?, ?, ?)",
                    (version, name, sha256, stamp),
                )
        return max(version for version, _, _, _ in migrations)
    finally:
        conn.close()


def _split_sql_statements(sql: str) -> list[str]:
    statements: list[str] = []
    buffer: list[str] = []
    for line in sql.splitlines(keepends=True):
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("--")):
            continue
        buffer.append(line)
        chunk = "".join(buffer)
        if sqlite3.complete_statement(chunk):
            cleaned = chunk.strip()
            if cleaned:
                statements.append(cleaned)
            buffer.clear()
    trailing = "".join(buffer).strip()
    if trailing:
        statements.append(trailing)
    return statements


def verify_schema_version(
    conn: sqlite3.Connection,
    *,
    expected_version: int = EXPECTED_SCHEMA_VERSION,
    migrations_dir: Path = DEFAULT_MIGRATIONS_DIR,
) -> int:
    """Ensure the database matches the exact expected migration version and checksums."""
    migrations = _migration_files(migrations_dir)
    expected_map = {version: (name, sha256) for version, name, _, sha256 in migrations}
    if expected_version not in expected_map:
        raise SchemaMismatchError(f"unknown expected schema version {expected_version}")
    try:
        rows = conn.execute(
            "SELECT version, name, sha256 FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
    except sqlite3.Error as exc:
        raise SchemaMismatchError(f"schema_migrations missing or unreadable: {exc}") from exc
    if not rows:
        raise SchemaMismatchError("database is not migrated")
    actual = {row["version"]: (row["name"], row["sha256"]) for row in rows}
    if max(actual) != expected_version:
        raise SchemaMismatchError(
            f"database schema version {max(actual)} != expected {expected_version}"
        )
    for version, expected_pair in expected_map.items():
        if version <= expected_version and actual.get(version) != expected_pair:
            raise SchemaMismatchError(f"migration {version} missing or modified")
    return expected_version
