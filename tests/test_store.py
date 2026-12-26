"""Unit tests for CallGate AI privacy helpers and immutable SQLite compliance store."""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiosqlite
import pytest

from callgate.models import Channel, DecisionStatus, RuleTriggered
from callgate.store import ComplianceStore, hash_phone, mask_phone


def test_hash_phone_deterministic_sha256() -> None:
    digest1 = hash_phone("+14155552671")
    digest2 = hash_phone("  +14155552671  ")
    other = hash_phone("+14155552672")

    assert digest1 == digest2
    assert digest1 != other
    assert len(digest1) == 64
    assert "+14155552671" not in digest1

    with pytest.raises(ValueError):
        hash_phone("")
    with pytest.raises(ValueError):
        hash_phone("   ")


def test_mask_phone_formats_valid_and_hides_invalid_inputs() -> None:
    assert mask_phone("+14155552671") == "+1415***2671"
    assert mask_phone("+442079460958") == "+4420***0958"
    assert mask_phone("+67712345") == "+67***45"

    for bad_input in [
        "",
        "   ",
        "12345",
        "+12345",
        "not-a-phone",
        "123-45-6789",
        "4111-1111-1111-1111",
        "4155552671",
    ]:
        masked = mask_phone(bad_input)
        assert masked == "<invalid>"
        if bad_input.strip():
            assert bad_input.strip() not in masked


async def test_dnc_registry_async_and_sync_no_raw_pii(tmp_path: Path) -> None:
    db_file = tmp_path / "dnc_test.db"
    store = ComplianceStore(db_file)
    await store.initialize()

    raw_phone_1 = "+14155552671"
    raw_phone_2 = "+12125550199"

    assert await store.is_dnc(raw_phone_1) is False
    entry1 = await store.add_dnc(raw_phone_1, reason="sms_stop", source="webhook")
    assert entry1.masked_phone == "+1415***2671"
    assert entry1.phone_hash == hash_phone(raw_phone_1)
    assert await store.is_dnc(raw_phone_1) is True
    assert store.is_dnc_sync(raw_phone_1) is True

    # Idempotent re-add updates metadata cleanly without raising IntegrityError
    updated = await store.add_dnc(raw_phone_1, reason="manual_review", source="api")
    assert updated.reason == "manual_review"
    assert await store.is_dnc(raw_phone_1) is True

    # Sync add/check
    assert store.is_dnc_sync(raw_phone_2) is False
    entry2 = store.add_dnc_sync(raw_phone_2, reason="cli_opt_out", source="cli")
    assert entry2.masked_phone == "+1212***0199"
    assert store.is_dnc_sync(raw_phone_2) is True
    assert await store.is_dnc(raw_phone_2) is True

    # Inspect raw SQLite bytes/rows to verify raw phone numbers are never stored
    with sqlite3.connect(db_file) as conn:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        rows = conn.execute("SELECT phone_hash, masked_phone FROM dnc_registry").fetchall()
        serialized = repr(rows)
        assert raw_phone_1 not in serialized
        assert raw_phone_2 not in serialized


async def test_frequency_cap_counting_and_window_expiration(tmp_path: Path) -> None:
    db_file = tmp_path / "freq_window.db"
    store = ComplianceStore(db_file)
    await store.initialize()

    phone = "+14155552671"
    base_time = datetime(2026, 6, 15, 14, 0, 0, tzinfo=UTC)

    await store.record_attempt(phone, Channel.VOICE, base_time)
    await store.record_attempt(phone, Channel.SMS, base_time + timedelta(hours=2, microseconds=500))

    assert (
        await store.count_attempts_in_window(phone, base_time + timedelta(hours=3), window_hours=24)
        == 2
    )
    assert (
        store.count_attempts_in_window_sync(phone, base_time + timedelta(hours=3), window_hours=24)
        == 2
    )

    # At base_time + 24h, the first attempt (exactly 24h old) has expired; second remains
    assert (
        await store.count_attempts_in_window(
            phone, base_time + timedelta(hours=24), window_hours=24
        )
        == 1
    )

    # At base_time + 27h, both attempts have expired outside the 24h window
    assert (
        await store.count_attempts_in_window(
            phone, base_time + timedelta(hours=27), window_hours=24
        )
        == 0
    )


async def test_atomic_check_and_record_attempt_and_concurrency(tmp_path: Path) -> None:
    db_file = tmp_path / "atomic_cap.db"
    store = ComplianceStore(db_file)
    await store.initialize()

    phone = "+14155550100"
    t0 = datetime(2026, 7, 1, 15, 0, 0, tzinfo=UTC)

    # Dry-run evaluation does not consume an attempt
    allowed, count = await store.check_and_record_attempt(
        phone, Channel.VOICE, t0, max_attempts=3, window_hours=24, record_attempt=False
    )
    assert (allowed, count) == (True, 0)

    # Sequential attempts up to max_attempts=3
    assert await store.check_and_record_attempt(
        phone, Channel.VOICE, t0 + timedelta(minutes=1), max_attempts=3, window_hours=24
    ) == (True, 1)
    assert await store.check_and_record_attempt(
        phone, Channel.VOICE, t0 + timedelta(minutes=2), max_attempts=3, window_hours=24
    ) == (True, 2)
    assert store.check_and_record_attempt_sync(
        phone, Channel.SMS, t0 + timedelta(minutes=3), max_attempts=3, window_hours=24
    ) == (True, 3)

    # 4th attempt within 24h window is blocked and not recorded
    assert await store.check_and_record_attempt(
        phone, Channel.VOICE, t0 + timedelta(minutes=4), max_attempts=3, window_hours=24
    ) == (False, 3)
    assert store.check_and_record_attempt_sync(
        phone, Channel.VOICE, t0 + timedelta(minutes=5), max_attempts=3, window_hours=24
    ) == (False, 3)

    # Concurrent race test: 10 simultaneous calls against max_attempts=3
    race_phone = "+14155550199"
    results = await asyncio.gather(
        *[
            store.check_and_record_attempt(
                race_phone,
                Channel.VOICE,
                t0 + timedelta(seconds=i),
                max_attempts=3,
                window_hours=24,
            )
            for i in range(10)
        ]
    )
    allowed_results = [allowed for allowed, _ in results if allowed]
    blocked_results = [allowed for allowed, _ in results if not allowed]
    assert len(allowed_results) == 3
    assert len(blocked_results) == 7
    assert (
        await store.count_attempts_in_window(race_phone, t0 + timedelta(minutes=1), window_hours=24)
        == 3
    )


async def test_audit_log_insertion_retrieval_and_immutability_triggers(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_immutable.db"
    store = ComplianceStore(db_file)
    store.initialize_sync()

    id1 = await store.append_audit(
        status=DecisionStatus.ALLOWED,
        masked_phone="+1415***2671",
        channel=Channel.VOICE,
        rule_triggered=RuleTriggered.NONE,
        reason="Compliant call allowed.",
        recipient_timezone="America/Los_Angeles",
        recipient_local_time="10:30:00",
        agent_id="sales-bot-1",
    )
    id2 = store.append_audit_sync(
        status=DecisionStatus.BLOCKED,
        masked_phone="+1212***0199",
        channel=Channel.SMS,
        rule_triggered=RuleTriggered.DNC_REGISTRY,
        reason="Recipient is registered on Do-Not-Call list.",
        recipient_timezone="America/New_York",
        recipient_local_time="13:30:00",
        agent_id="outreach-bot-2",
    )

    assert id1 == 1
    assert id2 == 2

    records_async = await store.list_audit_logs(limit=10)
    records_sync = store.list_audit_logs_sync(limit=10)
    assert len(records_async) == 2
    assert records_async == records_sync
    # Most recent first
    assert records_async[0].id == 2
    assert records_async[0].status == DecisionStatus.BLOCKED
    assert records_async[0].rule_triggered == "DNC_REGISTRY"
    assert records_async[1].id == 1
    assert records_async[1].status == DecisionStatus.ALLOWED
    assert records_async[1].agent_id == "sales-bot-1"

    # Verify SQLite triggers reject UPDATE and DELETE with IntegrityError (sync)
    with sqlite3.connect(db_file) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only and immutable"):
            conn.execute(
                "UPDATE compliance_audit_log SET status = 'ALLOWED' WHERE id = ?",
                (id2,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only and immutable"):
            conn.execute(
                "DELETE FROM compliance_audit_log WHERE id = ?",
                (id2,),
            )

    # Verify SQLite triggers reject UPDATE and DELETE via aiosqlite as well
    async with aiosqlite.connect(db_file) as db:
        with pytest.raises(sqlite3.IntegrityError, match="append-only and immutable"):
            await db.execute(
                "UPDATE compliance_audit_log SET reason = 'tampered' WHERE id = ?",
                (id1,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only and immutable"):
            await db.execute("DELETE FROM compliance_audit_log")

    # Audit records remain completely untouched
    untouched = await store.list_audit_logs(limit=10)
    assert len(untouched) == 2
    assert untouched[0].status == DecisionStatus.BLOCKED
    assert untouched[1].reason == "Compliant call allowed."
