"""Free-tier admission journal and measured Interactions provider."""

import asyncio
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import stat
import time

from opsguardian.domain.context import ModelContext

from .attestation import FreeTierAttestation, load_attestation
from .controller import ModelReply
from .gemini import ProviderUnavailable
from .gemini_response import MODEL_ID
from .interactions import COUNT_ENDPOINT, INTERACTIONS_ENDPOINT, FixedTransport, binding, decode, observed_usage, prepare


class LiveJournal:
    """Controller-private SQLite. A crash leaving a pending request fences its session."""

    def __init__(self, path: Path, session_id: str) -> None:
        self.path = path
        self.session_id = session_id
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ProviderUnavailable("LIVE journal must be a private regular file")
        finally:
            os.close(descriptor)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS requests (
                    session TEXT NOT NULL, reservation TEXT NOT NULL, digest TEXT NOT NULL,
                    counted_at REAL NOT NULL, sent_at REAL, measured INTEGER,
                    outcome TEXT NOT NULL, prompt INTEGER, visible INTEGER, thought INTEGER, overrun INTEGER,
                    PRIMARY KEY (session, reservation)
                )
            """)

    def start(self, reservation: str, digest: str, attestation: FreeTierAttestation) -> None:
        if attestation.session_id != self.session_id:
            raise ProviderUnavailable("attestation session mismatch")
        now = time.time()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT counted_at, sent_at, outcome FROM requests WHERE session = ?", (self.session_id,)
            ).fetchall()
            if any(outcome in {"pending", "fenced"} for _, _, outcome in rows):
                raise ProviderUnavailable("provider session fenced by an uncertain previous request")
            n = len(rows)
            recent = sum(stamp > now - 60 for c, s, _ in rows for stamp in (c, s) if stamp is not None)
            recent_generation = sum(s is not None and s > now - 60 for _, s, _ in rows)
            if (
                n >= min(attestation.remaining_count_requests, attestation.remaining_generation_requests, 12)
                or 2 * (n + 1) > attestation.quota_requests_per_day
                or recent + 2 > attestation.quota_requests_per_minute
                or (recent_generation + 1) * 12_000 > attestation.quota_input_tokens_per_minute
            ):
                raise ProviderUnavailable("defined free-tier request quota unavailable")
            db.execute(
                "INSERT INTO requests VALUES (?, ?, ?, ?, NULL, NULL, 'pending', NULL, NULL, NULL, NULL)",
                (self.session_id, reservation, digest, now),
            )

    def validate_completed(self, reservation: str) -> None:
        with closing(sqlite3.connect(self.path)) as db:
            completed = db.execute(
                """SELECT 1 FROM requests WHERE session = ? AND reservation = ? AND outcome = 'complete'
                AND NOT EXISTS (
                    SELECT 1 FROM requests WHERE session = ? AND outcome IN ('pending', 'fenced')
                )""",
                (self.session_id, reservation, self.session_id),
            ).fetchone()
        if completed is None:
            raise ProviderUnavailable("provider decision is not current")

    def validate_session(self) -> None:
        with closing(sqlite3.connect(self.path)) as db:
            uncertain = db.execute(
                "SELECT 1 FROM requests WHERE session = ? AND outcome IN ('pending', 'fenced')",
                (self.session_id,),
            ).fetchone()
        if uncertain is not None:
            raise ProviderUnavailable("provider session fenced by an uncertain previous request")

    def fence(self, reservation: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE requests SET outcome = 'fenced' WHERE session = ? AND reservation = ?",
                (self.session_id, reservation),
            )

    def generation(self, reservation: str, digest: str, measured: int) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute(
                """UPDATE requests SET sent_at = ?, measured = ?
                WHERE session = ? AND reservation = ? AND digest = ?
                AND sent_at IS NULL AND outcome = 'pending'""",
                (time.time(), measured, self.session_id, reservation, digest),
            )
            if row.rowcount != 1:
                raise ProviderUnavailable("count and generation binding mismatch")

    def finish(self, reservation: str, outcome: str, observed: tuple[int | None, int | None, int | None]) -> None:
        # Preserve observed counts without clamping. SQLite's integer storage is
        # bounded, so stringify very large values to preserve exact evidence.
        recorded = tuple(value if value is None or value <= 2**63 - 1 else f"tokens:{value}"
                         for value in observed)
        prompt, visible, thought = observed
        overrun = None
        if prompt is not None and visible is not None and thought is not None:
            estimated = (3 * prompt + 25 * (visible + thought) + 9) // 10
            amount = max(0, estimated - 8_600)
            overrun = amount if amount <= 2**63 - 1 else f"microusd:{amount}"
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute(
                """UPDATE requests SET outcome = ?, prompt = ?, visible = ?, thought = ?, overrun = ?
                WHERE session = ? AND reservation = ? AND outcome = 'pending'""",
                (outcome, *recorded, overrun, self.session_id, reservation),
            )
            if row.rowcount != 1:
                raise ProviderUnavailable("provider journal outcome rejected")


class LiveProvider:
    model_id = MODEL_ID

    def __init__(self, *, journal: LiveJournal, key: str, project: str, attestation: Path,
                 transport: FixedTransport | None = None) -> None:
        self.journal = journal
        self.key = key
        self.project = project
        self.attestation = attestation
        self.send = transport or FixedTransport(key)

    def validate_attestation(self) -> FreeTierAttestation:
        return load_attestation(
            self.attestation, project_number=self.project,
            session_id=self.journal.session_id, key=self.key, now=datetime.now(timezone.utc),
        )

    def validate_completed(self, reservation: str) -> None:
        self.validate_attestation()
        self.journal.validate_completed(reservation)

    def fence(self, reservation: str) -> None:
        self.journal.fence(reservation)

    async def decide_reserved(self, context: ModelContext, timeout_s: float, reservation: str,
                              check_authority: Callable[[], object]) -> ModelReply:
        if not 0 < timeout_s <= 30:
            raise ProviderUnavailable("invalid inference deadline")

        def authorized() -> FreeTierAttestation:
            check_authority()
            return self.validate_attestation()

        async with asyncio.timeout(timeout_s):
            count, generation = prepare(context)
            digest = binding(count, generation, self.journal.session_id, reservation)
            attestation = authorized()
            self.journal.start(reservation, digest, attestation)
            observed = (None, None, None)
            try:
                if authorized() != attestation:
                    raise ProviderUnavailable("free-tier attestation changed")
                result = await self.send(COUNT_ENDPOINT, count)
                measured = result.get("totalTokens")
                if type(measured) is not int or not 0 <= measured <= 8_000:
                    raise ProviderUnavailable("measured Gemini input unavailable or over limit")
                if authorized() != attestation:
                    raise ProviderUnavailable("free-tier attestation changed")
                self.journal.generation(reservation, digest, measured)
                if authorized() != attestation:
                    raise ProviderUnavailable("free-tier attestation changed")
                response = await self.send(INTERACTIONS_ENDPOINT, generation)
                observed = observed_usage(response)
                reply = decode(response)
                if authorized() != attestation:
                    raise ProviderUnavailable("free-tier attestation changed")
                self.journal.finish(reservation, "complete", observed)
                return reply
            except BaseException:
                self.journal.finish(reservation, "fenced", observed)
                raise
