"""Privacy helpers and SQLite-backed immutable compliance store for CallGate AI."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiosqlite

from callgate.models import AuditRecord, Channel, DecisionStatus, DncEntry, RuleTriggered

_E164_RE = re.compile(r"^\+[1-9]\d{6,14}\Z")
_MASKED_PHONE_RE = re.compile(r"^\+[1-9]\d{1,3}\*\*\*\d{2,4}\Z")

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS dnc_registry (
        phone_hash TEXT PRIMARY KEY,
        masked_phone TEXT NOT NULL,
        reason TEXT NOT NULL,
        source TEXT NOT NULL,
        created_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS contact_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        phone_hash TEXT NOT NULL,
        masked_phone TEXT NOT NULL,
        channel TEXT NOT NULL,
        attempted_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_contact_attempts_hash_time
    ON contact_attempts (phone_hash, attempted_at_utc);
    """,
    """
    CREATE TABLE IF NOT EXISTS compliance_audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp_utc TEXT NOT NULL,
        status TEXT NOT NULL,
        masked_phone TEXT NOT NULL,
        channel TEXT NOT NULL,
        rule_triggered TEXT NOT NULL,
        reason TEXT NOT NULL,
        recipient_timezone TEXT,
        recipient_local_time TEXT,
        agent_id TEXT
    );
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_audit_update
    BEFORE UPDATE ON compliance_audit_log
    BEGIN
        SELECT RAISE(ABORT, 'compliance_audit_log is append-only and immutable');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
    BEFORE DELETE ON compliance_audit_log
    BEGIN
        SELECT RAISE(ABORT, 'compliance_audit_log is append-only and immutable');
    END;
    """,
)


def format_utc(dt: datetime | None = None) -> str:
    """Format a datetime as a fixed-precision UTC ISO-8601 string (microsecond precision).

    Fixed microsecond precision ensures lexicographical SQLite string comparisons
    always match chronological ordering.
    """
    target = datetime.now(UTC) if dt is None else dt
    utc_dt = target.replace(tzinfo=UTC) if target.tzinfo is None else target.astimezone(UTC)
    return utc_dt.isoformat(timespec="microseconds")


def hash_phone(e164: str) -> str:
    """Return the SHA-256 hex digest of a normalized E.164 phone number."""
    if not isinstance(e164, str) or not e164.strip():
        raise ValueError("Phone number for hashing must be a non-empty string.")
    return hashlib.sha256(e164.strip().encode("utf-8")).hexdigest()


def mask_phone(phone: str) -> str:
    """Mask a phone number for safe storage/display without exposing raw PII.

    Example: ``+14155552671`` -> ``+1415***2671``.
    Short, malformed, or non-E.164 inputs return ``"<invalid>"`` without echoing input.
    """
    if not isinstance(phone, str):
        return "<invalid>"
    cleaned = phone.strip()
    if not _E164_RE.match(cleaned):
        return "<invalid>"
    if len(cleaned) >= 11:
        return f"{cleaned[:5]}***{cleaned[-4:]}"
    return f"{cleaned[:3]}***{cleaned[-2:]}"


def _sanitize_masked_phone(value: str) -> str:
    """Guarantee only a valid masked phone pattern or ``<invalid>`` reaches the audit log."""
    if not isinstance(value, str):
        return "<invalid>"
    cleaned = value.strip()
    if cleaned == "<invalid>" or _MASKED_PHONE_RE.match(cleaned):
        return cleaned
    if _E164_RE.match(cleaned):
        return mask_phone(cleaned)
    return "<invalid>"


def _row_to_audit_record(row: sqlite3.Row | tuple[object, ...]) -> AuditRecord:
    return AuditRecord(
        id=int(row[0]),  # type: ignore[arg-type]
        timestamp_utc=str(row[1]),
        status=DecisionStatus(str(row[2])),
        masked_phone=str(row[3]),
        channel=str(row[4]),
        rule_triggered=str(row[5]),
        reason=str(row[6]),
        recipient_timezone=str(row[7]) if row[7] is not None else None,
        recipient_local_time=str(row[8]) if row[8] is not None else None,
        agent_id=str(row[9]) if row[9] is not None else None,
    )


class ComplianceStore:
    """SQLite-backed DNC registry, frequency-cap tracker, and immutable audit store."""

    def __init__(self, db_path: str | Path = "callgate.db") -> None:
        self.db_path = str(db_path)

    def _ensure_parent_dir(self) -> None:
        if self.db_path != ":memory:":
            parent = Path(self.db_path).parent
            if str(parent) and not parent.exists():
                parent.mkdir(parents=True, exist_ok=True)

    @asynccontextmanager
    async def _connect_async(self) -> AsyncIterator[aiosqlite.Connection]:
        self._ensure_parent_dir()
        db = await aiosqlite.connect(self.db_path, isolation_level=None)
        try:
            await db.execute("PRAGMA busy_timeout=5000;")
            yield db
        finally:
            await db.close()

    @contextmanager
    def _connect_sync(self) -> Iterator[sqlite3.Connection]:
        self._ensure_parent_dir()
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout=5000;")
            yield conn
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Async API (FastAPI / Engine)
    # ------------------------------------------------------------------

    async def initialize(self) -> None:
        """Initialize WAL mode, tables, indexes, and append-only audit triggers."""
        async with self._connect_async() as db:
            await db.execute("PRAGMA journal_mode=WAL;")
            for statement in _SCHEMA_STATEMENTS:
                await db.execute(statement)

    async def add_dnc(
        self,
        e164: str,
        reason: str = "user_opt_out",
        source: str = "api",
    ) -> DncEntry:
        """Add or update a phone number in the hashed DNC registry."""
        phone_hash = hash_phone(e164)
        masked = mask_phone(e164)
        created_at = format_utc()
        async with self._connect_async() as db:
            await db.execute(
                """
                INSERT INTO dnc_registry (phone_hash, masked_phone, reason, source, created_at_utc)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(phone_hash) DO UPDATE SET
                    masked_phone = excluded.masked_phone,
                    reason = excluded.reason,
                    source = excluded.source,
                    created_at_utc = excluded.created_at_utc
                """,
                (phone_hash, masked, reason, source, created_at),
            )
        return DncEntry(
            phone_hash=phone_hash,
            masked_phone=masked,
            reason=reason,
            source=source,
            created_at_utc=created_at,
        )

    async def is_dnc(self, e164: str) -> bool:
        """Check whether an E.164 phone number is present in the DNC registry."""
        phone_hash = hash_phone(e164)
        async with self._connect_async() as db:
            cursor = await db.execute(
                "SELECT 1 FROM dnc_registry WHERE phone_hash = ? LIMIT 1",
                (phone_hash,),
            )
            row = await cursor.fetchone()
            await cursor.close()
        return row is not None

    async def count_attempts_in_window(
        self,
        e164: str,
        now_utc: datetime,
        window_hours: int,
    ) -> int:
        """Count recorded contact attempts for ``e164`` within the trailing ``window_hours``."""
        phone_hash = hash_phone(e164)
        window_start = format_utc(now_utc - timedelta(hours=window_hours))
        async with self._connect_async() as db:
            cursor = await db.execute(
                """
                SELECT COUNT(*) FROM contact_attempts
                WHERE phone_hash = ? AND attempted_at_utc > ?
                """,
                (phone_hash, window_start),
            )
            row = await cursor.fetchone()
            await cursor.close()
        return int(row[0]) if row is not None else 0

    async def record_attempt(
        self,
        e164: str,
        channel: Channel | str,
        attempted_at_utc: datetime | None = None,
    ) -> int:
        """Record a single outbound contact attempt."""
        phone_hash = hash_phone(e164)
        masked = mask_phone(e164)
        timestamp = format_utc(attempted_at_utc)
        async with self._connect_async() as db:
            cursor = await db.execute(
                """
                INSERT INTO contact_attempts (phone_hash, masked_phone, channel, attempted_at_utc)
                VALUES (?, ?, ?, ?)
                """,
                (phone_hash, masked, str(channel), timestamp),
            )
            row_id = int(cursor.lastrowid or 0)
            await cursor.close()
        return row_id

    async def check_and_record_attempt(
        self,
        e164: str,
        channel: Channel | str,
        now_utc: datetime,
        max_attempts: int,
        window_hours: int,
        record_attempt: bool = True,
    ) -> tuple[bool, int]:
        """Atomically check frequency cap and record attempt under ``BEGIN IMMEDIATE``.

        Returns ``(allowed, attempts_count_in_window)``, where ``allowed`` is ``True``
        if the attempt count prior to insertion is strictly less than ``max_attempts``.
        """
        phone_hash = hash_phone(e164)
        masked = mask_phone(e164)
        window_start = format_utc(now_utc - timedelta(hours=window_hours))
        now_iso = format_utc(now_utc)

        async with self._connect_async() as db:
            await db.execute("BEGIN IMMEDIATE;")
            try:
                cursor = await db.execute(
                    """
                    SELECT COUNT(*) FROM contact_attempts
                    WHERE phone_hash = ? AND attempted_at_utc > ?
                    """,
                    (phone_hash, window_start),
                )
                row = await cursor.fetchone()
                await cursor.close()
                count_before = int(row[0]) if row is not None else 0

                allowed = count_before < max_attempts
                attempts_in_window = count_before

                if allowed and record_attempt:
                    await db.execute(
                        """
                        INSERT INTO contact_attempts (
                            phone_hash, masked_phone, channel, attempted_at_utc
                        )
                        VALUES (?, ?, ?, ?)
                        """,
                        (phone_hash, masked, str(channel), now_iso),
                    )
                    attempts_in_window = count_before + 1

                await db.execute("COMMIT;")
                return allowed, attempts_in_window
            except BaseException:
                if db.in_transaction:
                    await db.execute("ROLLBACK;")
                raise

    async def append_audit(
        self,
        status: DecisionStatus | str,
        masked_phone: str,
        channel: Channel | str,
        rule_triggered: RuleTriggered | str,
        reason: str,
        recipient_timezone: str | None = None,
        recipient_local_time: str | None = None,
        agent_id: str | None = None,
        timestamp_utc: datetime | str | None = None,
    ) -> int:
        """Append an immutable decision record to ``compliance_audit_log``."""
        ts = timestamp_utc if isinstance(timestamp_utc, str) else format_utc(timestamp_utc)
        safe_masked = _sanitize_masked_phone(masked_phone)
        async with self._connect_async() as db:
            cursor = await db.execute(
                """
                INSERT INTO compliance_audit_log (
                    timestamp_utc,
                    status,
                    masked_phone,
                    channel,
                    rule_triggered,
                    reason,
                    recipient_timezone,
                    recipient_local_time,
                    agent_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    str(status),
                    safe_masked,
                    str(channel),
                    str(rule_triggered),
                    reason,
                    recipient_timezone,
                    recipient_local_time,
                    agent_id,
                ),
            )
            audit_id = int(cursor.lastrowid or 0)
            await cursor.close()
        return audit_id

    async def list_audit_logs(self, limit: int = 25) -> list[AuditRecord]:
        """Return the most recent audit records ordered newest first."""
        if limit < 0:
            raise ValueError("Audit log limit must be non-negative.")
        async with self._connect_async() as db:
            cursor = await db.execute(
                """
                SELECT
                    id,
                    timestamp_utc,
                    status,
                    masked_phone,
                    channel,
                    rule_triggered,
                    reason,
                    recipient_timezone,
                    recipient_local_time,
                    agent_id
                FROM compliance_audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = await cursor.fetchall()
            await cursor.close()
        return [_row_to_audit_record(row) for row in rows]

    # ------------------------------------------------------------------
    # Sync API (CLI / Scripts)
    # ------------------------------------------------------------------

    def initialize_sync(self) -> None:
        """Synchronously initialize WAL mode, tables, indexes, and triggers."""
        with self._connect_sync() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            for statement in _SCHEMA_STATEMENTS:
                conn.execute(statement)

    def add_dnc_sync(
        self,
        e164: str,
        reason: str = "user_opt_out",
        source: str = "cli",
    ) -> DncEntry:
        """Synchronously add or update a phone number in the hashed DNC registry."""
        phone_hash = hash_phone(e164)
        masked = mask_phone(e164)
        created_at = format_utc()
        with self._connect_sync() as conn:
            conn.execute(
                """
                INSERT INTO dnc_registry (phone_hash, masked_phone, reason, source, created_at_utc)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(phone_hash) DO UPDATE SET
                    masked_phone = excluded.masked_phone,
                    reason = excluded.reason,
                    source = excluded.source,
                    created_at_utc = excluded.created_at_utc
                """,
                (phone_hash, masked, reason, source, created_at),
            )
        return DncEntry(
            phone_hash=phone_hash,
            masked_phone=masked,
            reason=reason,
            source=source,
            created_at_utc=created_at,
        )

    def is_dnc_sync(self, e164: str) -> bool:
        """Synchronously check whether an E.164 phone number is in the DNC registry."""
        phone_hash = hash_phone(e164)
        with self._connect_sync() as conn:
            cursor = conn.execute(
                "SELECT 1 FROM dnc_registry WHERE phone_hash = ? LIMIT 1",
                (phone_hash,),
            )
            row = cursor.fetchone()
            cursor.close()
        return row is not None

    def count_attempts_in_window_sync(
        self,
        e164: str,
        now_utc: datetime,
        window_hours: int,
    ) -> int:
        """Synchronously count recorded contact attempts within the trailing window."""
        phone_hash = hash_phone(e164)
        window_start = format_utc(now_utc - timedelta(hours=window_hours))
        with self._connect_sync() as conn:
            cursor = conn.execute(
                """
                SELECT COUNT(*) FROM contact_attempts
                WHERE phone_hash = ? AND attempted_at_utc > ?
                """,
                (phone_hash, window_start),
            )
            row = cursor.fetchone()
            cursor.close()
        return int(row[0]) if row is not None else 0

    def record_attempt_sync(
        self,
        e164: str,
        channel: Channel | str,
        attempted_at_utc: datetime | None = None,
    ) -> int:
        """Synchronously record a single outbound contact attempt."""
        phone_hash = hash_phone(e164)
        masked = mask_phone(e164)
        timestamp = format_utc(attempted_at_utc)
        with self._connect_sync() as conn:
            cursor = conn.execute(
                """
                INSERT INTO contact_attempts (phone_hash, masked_phone, channel, attempted_at_utc)
                VALUES (?, ?, ?, ?)
                """,
                (phone_hash, masked, str(channel), timestamp),
            )
            row_id = int(cursor.lastrowid or 0)
            cursor.close()
        return row_id

    def check_and_record_attempt_sync(
        self,
        e164: str,
        channel: Channel | str,
        now_utc: datetime,
        max_attempts: int,
        window_hours: int,
        record_attempt: bool = True,
    ) -> tuple[bool, int]:
        """Synchronously check frequency cap and record attempt under ``BEGIN IMMEDIATE``."""
        phone_hash = hash_phone(e164)
        masked = mask_phone(e164)
        window_start = format_utc(now_utc - timedelta(hours=window_hours))
        now_iso = format_utc(now_utc)

        with self._connect_sync() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cursor = conn.execute(
                    """
                    SELECT COUNT(*) FROM contact_attempts
                    WHERE phone_hash = ? AND attempted_at_utc > ?
                    """,
                    (phone_hash, window_start),
                )
                row = cursor.fetchone()
                cursor.close()
                count_before = int(row[0]) if row is not None else 0

                allowed = count_before < max_attempts
                attempts_in_window = count_before

                if allowed and record_attempt:
                    conn.execute(
                        """
                        INSERT INTO contact_attempts (
                            phone_hash, masked_phone, channel, attempted_at_utc
                        )
                        VALUES (?, ?, ?, ?)
                        """,
                        (phone_hash, masked, str(channel), now_iso),
                    )
                    attempts_in_window = count_before + 1

                conn.execute("COMMIT;")
                return allowed, attempts_in_window
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    def append_audit_sync(
        self,
        status: DecisionStatus | str,
        masked_phone: str,
        channel: Channel | str,
        rule_triggered: RuleTriggered | str,
        reason: str,
        recipient_timezone: str | None = None,
        recipient_local_time: str | None = None,
        agent_id: str | None = None,
        timestamp_utc: datetime | str | None = None,
    ) -> int:
        """Synchronously append an immutable decision record to ``compliance_audit_log``."""
        ts = timestamp_utc if isinstance(timestamp_utc, str) else format_utc(timestamp_utc)
        safe_masked = _sanitize_masked_phone(masked_phone)
        with self._connect_sync() as conn:
            cursor = conn.execute(
                """
                INSERT INTO compliance_audit_log (
                    timestamp_utc,
                    status,
                    masked_phone,
                    channel,
                    rule_triggered,
                    reason,
                    recipient_timezone,
                    recipient_local_time,
                    agent_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    str(status),
                    safe_masked,
                    str(channel),
                    str(rule_triggered),
                    reason,
                    recipient_timezone,
                    recipient_local_time,
                    agent_id,
                ),
            )
            audit_id = int(cursor.lastrowid or 0)
            cursor.close()
        return audit_id

    def list_audit_logs_sync(self, limit: int = 25) -> list[AuditRecord]:
        """Synchronously return the most recent audit records ordered newest first."""
        if limit < 0:
            raise ValueError("Audit log limit must be non-negative.")
        with self._connect_sync() as conn:
            cursor = conn.execute(
                """
                SELECT
                    id,
                    timestamp_utc,
                    status,
                    masked_phone,
                    channel,
                    rule_triggered,
                    reason,
                    recipient_timezone,
                    recipient_local_time,
                    agent_id
                FROM compliance_audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = cursor.fetchall()
            cursor.close()
        return [_row_to_audit_record(row) for row in rows]
