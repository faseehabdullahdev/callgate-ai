"""Unit tests for phone normalization, timezone resolution, quiet hours, and RuleEngine."""

from __future__ import annotations

from datetime import UTC, datetime, time
from pathlib import Path
from unittest.mock import patch

import pytest

from callgate.config import FrequencyCapConfig, PolicyConfig, QuietHoursConfig
from callgate.models import Channel, DecisionStatus, GateRequest, RuleTriggered
from callgate.rules import (
    RuleEngine,
    is_within_quiet_hours,
    normalize_phone,
    resolve_timezones,
)
from callgate.store import ComplianceStore


@pytest.mark.parametrize(
    ("raw", "region", "expected"),
    [
        ("+14155552671", "US", "+14155552671"),
        ("(415) 555-2671", "US", "+14155552671"),
        ("1-415-555-2671", "US", "+14155552671"),
        ("00442079460958", "US", "+442079460958"),
        ("00 44 20 7946 0958", "US", "+442079460958"),
        ("0014155552671", "US", "+14155552671"),
        ("00442079460958", "GB", "+442079460958"),
        ("+14155552671 ext. 99", "US", "+14155552671"),
        ("+14155552671 ext 1234", "US", "+14155552671"),
        ("+14155552671 extension 42", "US", "+14155552671"),
        ("+14155552671x99", "US", "+14155552671"),
        ("+14155552671;ext=99", "US", "+14155552671"),
        ("+14155552671 #77", "US", "+14155552671"),
        ("\u200b+1\u00a0415\u202f555-2671\ufeff", "US", "+14155552671"),
        ("+12125550143", "US", "+12125550143"),
    ],
)
def test_normalize_phone_valid(raw: str, region: str, expected: str) -> None:
    assert normalize_phone(raw, default_region=region) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "\u200b\ufeff",
        "1-800-FLOWERS",
        "+1415555CALL",
        "+14155552671 abc",
        "+14155552671 ext. abc",
        "12345",
        "+199999999999999999",
        "0000000000",
        "not-a-phone",
    ],
)
def test_normalize_phone_invalid(raw: str) -> None:
    assert normalize_phone(raw) is None


def test_normalize_phone_non_string() -> None:
    assert normalize_phone(None) is None  # type: ignore[arg-type]
    assert normalize_phone(14155552671) is None  # type: ignore[arg-type]


def test_resolve_timezones() -> None:
    assert "America/Los_Angeles" in resolve_timezones("+14155552671")
    assert "America/New_York" in resolve_timezones("+12125550143")

    with patch("callgate.rules.pn_timezone.time_zones_for_number", return_value=("Etc/Unknown",)):
        assert resolve_timezones("+14155552671") == []
        assert resolve_timezones("+14155552671", fallback_timezone="America/Chicago") == [
            "America/Chicago"
        ]


def test_is_within_quiet_hours_standard_window() -> None:
    start, end = time(8, 0), time(21, 0)
    assert is_within_quiet_hours(time(7, 59), start, end) is True
    assert is_within_quiet_hours(time(8, 0), start, end) is False
    assert is_within_quiet_hours(time(12, 30), start, end) is False
    assert is_within_quiet_hours(time(20, 59), start, end) is False
    assert is_within_quiet_hours(time(21, 0), start, end) is True
    assert is_within_quiet_hours(time(23, 15), start, end) is True


def test_is_within_quiet_hours_overnight_window() -> None:
    start, end = time(22, 0), time(6, 0)
    assert is_within_quiet_hours(time(22, 0), start, end) is False
    assert is_within_quiet_hours(time(23, 30), start, end) is False
    assert is_within_quiet_hours(time(5, 59), start, end) is False
    assert is_within_quiet_hours(time(6, 0), start, end) is True
    assert is_within_quiet_hours(time(12, 0), start, end) is True
    assert is_within_quiet_hours(time(21, 59), start, end) is True


async def test_quiet_hours_est_vs_pst(tmp_path: Path) -> None:
    db_path = tmp_path / "rules.db"
    policy = PolicyConfig(database_path=str(db_path))
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    # 2026-01-15T13:30:00Z -> NYC 08:30 EST (ALLOWED), SF 05:30 PST (BLOCKED)
    morning_utc = datetime(2026, 1, 15, 13, 30, tzinfo=UTC)

    nyc_decision = await engine.evaluate(
        GateRequest(
            phone_number="+12125550143",
            channel=Channel.VOICE,
            agent_id="agent-1",
            reference_time_utc=morning_utc,
        )
    )
    assert nyc_decision.allowed is True
    assert nyc_decision.status == DecisionStatus.ALLOWED
    assert nyc_decision.rule_triggered == RuleTriggered.NONE
    assert nyc_decision.recipient_timezone == "America/New_York"
    assert nyc_decision.masked_phone == "+1212***0143"
    assert nyc_decision.audit_id is not None

    sf_decision = await engine.evaluate(
        GateRequest(
            phone_number="+14155552671",
            channel=Channel.VOICE,
            agent_id="agent-1",
            reference_time_utc=morning_utc,
        )
    )
    assert sf_decision.allowed is False
    assert sf_decision.status == DecisionStatus.BLOCKED
    assert sf_decision.rule_triggered == RuleTriggered.QUIET_HOURS
    assert sf_decision.recipient_timezone == "America/Los_Angeles"
    assert sf_decision.recipient_local_time is not None
    assert "05:30:00" in sf_decision.recipient_local_time
    assert sf_decision.audit_id is not None


async def test_quiet_hours_evening_block(tmp_path: Path) -> None:
    db_path = tmp_path / "evening.db"
    policy = PolicyConfig(database_path=str(db_path))
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    # 2026-01-16T02:15:00Z -> NYC 21:15 EST (BLOCKED), SF 18:15 PST (ALLOWED)
    evening_utc = datetime(2026, 1, 16, 2, 15, tzinfo=UTC)

    nyc = await engine.evaluate(
        GateRequest(phone_number="+12125550143", reference_time_utc=evening_utc)
    )
    assert nyc.allowed is False
    assert nyc.rule_triggered == RuleTriggered.QUIET_HOURS
    assert nyc.recipient_timezone == "America/New_York"

    sf = await engine.evaluate(
        GateRequest(phone_number="+14155552671", reference_time_utc=evening_utc)
    )
    assert sf.allowed is True
    assert sf.rule_triggered == RuleTriggered.NONE
    assert sf.recipient_timezone == "America/Los_Angeles"


async def test_dnc_blocks_including_extension_bypass(tmp_path: Path) -> None:
    db_path = tmp_path / "dnc.db"
    policy = PolicyConfig(database_path=str(db_path))
    store = ComplianceStore(db_path)
    await store.initialize()
    await store.add_dnc("+14155552671", reason="user_opt_out", source="test")
    engine = RuleEngine(policy, store)

    midday_utc = datetime(2026, 1, 15, 20, 0, tzinfo=UTC)
    decision = await engine.evaluate(
        GateRequest(
            phone_number="+14155552671 ext. 99",
            channel=Channel.VOICE,
            reference_time_utc=midday_utc,
        )
    )
    assert decision.allowed is False
    assert decision.status == DecisionStatus.BLOCKED
    assert decision.rule_triggered == RuleTriggered.DNC_REGISTRY
    assert decision.masked_phone == "+1415***2671"
    assert decision.audit_id is not None

    semicolon_decision = await engine.evaluate(
        GateRequest(
            phone_number="(415) 555-2671;ext=404",
            channel=Channel.SMS,
            reference_time_utc=midday_utc,
        )
    )
    assert semicolon_decision.allowed is False
    assert semicolon_decision.rule_triggered == RuleTriggered.DNC_REGISTRY


async def test_frequency_cap_and_dry_run(tmp_path: Path) -> None:
    db_path = tmp_path / "freq.db"
    policy = PolicyConfig(
        database_path=str(db_path),
        frequency_cap=FrequencyCapConfig(enabled=True, max_attempts=3, window_hours=24),
    )
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    ref_time = datetime(2026, 1, 15, 19, 0, tzinfo=UTC)

    dry = await engine.evaluate(
        GateRequest(
            phone_number="+12125550143",
            reference_time_utc=ref_time,
            record_attempt=False,
        )
    )
    assert dry.allowed is True
    assert dry.attempts_in_window == 0

    for expected_count in (1, 2, 3):
        allowed = await engine.evaluate(
            GateRequest(
                phone_number="+12125550143",
                reference_time_utc=ref_time,
                record_attempt=True,
            )
        )
        assert allowed.allowed is True
        assert allowed.attempts_in_window == expected_count

    blocked = await engine.evaluate(
        GateRequest(
            phone_number="+12125550143",
            reference_time_utc=ref_time,
            record_attempt=True,
        )
    )
    assert blocked.allowed is False
    assert blocked.status == DecisionStatus.BLOCKED
    assert blocked.rule_triggered == RuleTriggered.FREQUENCY_CAP
    assert blocked.attempts_in_window == 3

    logs = await store.list_audit_logs(limit=10)
    assert len(logs) == 5
    assert all("+12125550143" not in log.reason for log in logs)
    assert all(log.masked_phone == "+1212***0143" for log in logs)


async def test_invalid_number_fail_closed_no_raw_leak(tmp_path: Path) -> None:
    db_path = tmp_path / "invalid.db"
    policy = PolicyConfig(database_path=str(db_path))
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    bad_input = "BAD-SECRET-12345"
    decision = await engine.evaluate(GateRequest(phone_number=bad_input))

    assert decision.allowed is False
    assert decision.status == DecisionStatus.BLOCKED
    assert decision.rule_triggered == RuleTriggered.INVALID_NUMBER
    assert decision.masked_phone == "<invalid>"
    assert bad_input not in decision.reason
    assert decision.audit_id is not None

    logs = await store.list_audit_logs(limit=5)
    assert len(logs) == 1
    assert logs[0].masked_phone == "<invalid>"
    assert bad_input not in logs[0].reason


async def test_timezone_unresolved_and_multi_tz_fail_closed(tmp_path: Path) -> None:
    db_path = tmp_path / "tz.db"
    policy = PolicyConfig(
        database_path=str(db_path),
        quiet_hours=QuietHoursConfig(enabled=True, start_time=time(8, 0), end_time=time(21, 0)),
        fail_closed=True,
    )
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    # 2026-01-15T13:30:00Z -> NYC 08:30 (open), LA 05:30 (quiet) -> must block
    morning_utc = datetime(2026, 1, 15, 13, 30, tzinfo=UTC)
    with patch("callgate.rules.pn_timezone.time_zones_for_number", return_value=("Etc/Unknown",)):
        unresolved = await engine.evaluate(
            GateRequest(phone_number="+12125550143", reference_time_utc=morning_utc)
        )
    assert unresolved.allowed is False
    assert unresolved.rule_triggered == RuleTriggered.TIMEZONE_UNRESOLVED

    with patch(
        "callgate.rules.pn_timezone.time_zones_for_number",
        return_value=("America/New_York", "America/Los_Angeles"),
    ):
        multi = await engine.evaluate(
            GateRequest(phone_number="+12125550143", reference_time_utc=morning_utc)
        )
    assert multi.allowed is False
    assert multi.rule_triggered == RuleTriggered.QUIET_HOURS
    assert multi.recipient_timezone == "America/Los_Angeles"


async def test_unexpected_exception_fails_closed_sanitized(tmp_path: Path) -> None:
    db_path = tmp_path / "err.db"
    policy = PolicyConfig(database_path=str(db_path), fail_closed=True)
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    with patch.object(store, "is_dnc", side_effect=RuntimeError("boom +14155552671")):
        decision = await engine.evaluate(GateRequest(phone_number="+14155552671"))

    assert decision.allowed is False
    assert decision.status == DecisionStatus.BLOCKED
    assert decision.rule_triggered == RuleTriggered.INTERNAL_ERROR
    assert "+14155552671" not in decision.reason
    assert "boom" not in decision.reason
    assert decision.audit_id is not None


def test_evaluate_sync(tmp_path: Path) -> None:
    db_path = tmp_path / "sync.db"
    policy = PolicyConfig(database_path=str(db_path))
    store = ComplianceStore(db_path)
    store.initialize_sync()
    engine = RuleEngine(policy, store)

    morning_utc = datetime(2026, 1, 15, 13, 30, tzinfo=UTC)
    allowed = engine.evaluate_sync(
        GateRequest(phone_number="+12125550143", reference_time_utc=morning_utc)
    )
    assert allowed.allowed is True
    assert allowed.audit_id is not None

    blocked = engine.evaluate_sync(
        GateRequest(phone_number="+14155552671", reference_time_utc=morning_utc)
    )
    assert blocked.allowed is False
    assert blocked.rule_triggered == RuleTriggered.QUIET_HOURS
    assert blocked.audit_id is not None
