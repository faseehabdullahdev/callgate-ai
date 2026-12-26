"""Unit tests for CallGate AI policy configuration and domain models."""

from __future__ import annotations

from datetime import UTC, datetime, time
from pathlib import Path

import pytest
from pydantic import ValidationError

from callgate import __version__
from callgate.config import (
    FrequencyCapConfig,
    PolicyConfig,
    QuietHoursConfig,
    load_policy,
)
from callgate.models import (
    Channel,
    DecisionStatus,
    GateDecision,
    GateRequest,
    RuleTriggered,
    ScrubFinding,
)


def test_version_exposed() -> None:
    assert __version__ == "0.1.0"


def test_load_default_callgate_yaml() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    policy = load_policy(repo_root / "callgate.yaml")

    assert policy.version == "1.0"
    assert policy.database_path == "callgate.db"
    assert policy.fail_closed is True
    assert policy.quiet_hours.enabled is True
    assert policy.quiet_hours.start_time == time(8, 0)
    assert policy.quiet_hours.end_time == time(21, 0)
    assert policy.quiet_hours.default_region == "US"
    assert policy.quiet_hours.fallback_timezone is None
    assert policy.frequency_cap.enabled is True
    assert policy.frequency_cap.max_attempts == 3
    assert policy.frequency_cap.window_hours == 24
    assert policy.scrubbers.ssn is True
    assert policy.scrubbers.credit_card is True
    assert policy.scrubbers.routing_number is True


def test_load_custom_valid_yaml(tmp_path: Path) -> None:
    custom_yaml = tmp_path / "custom_policy.yaml"
    custom_yaml.write_text(
        """
version: "1.1"
database_path: "custom.db"
fail_closed: false
quiet_hours:
  enabled: true
  start_time: "09:30:15"
  end_time: "20:00"
  default_region: "GB"
  fallback_timezone: "Europe/London"
frequency_cap:
  enabled: true
  max_attempts: 5
  window_hours: 48
scrubbers:
  ssn: true
  credit_card: false
  routing_number: true
""".strip(),
        encoding="utf-8",
    )

    policy = load_policy(custom_yaml)
    assert policy.version == "1.1"
    assert policy.database_path == "custom.db"
    assert policy.fail_closed is False
    assert policy.quiet_hours.start_time == time(9, 30, 15)
    assert policy.quiet_hours.end_time == time(20, 0, 0)
    assert policy.quiet_hours.default_region == "GB"
    assert policy.quiet_hours.fallback_timezone == "Europe/London"
    assert policy.frequency_cap.max_attempts == 5
    assert policy.frequency_cap.window_hours == 48
    assert policy.scrubbers.credit_card is False


@pytest.mark.parametrize(
    "bad_time",
    [
        "8:00",
        "25:00",
        "08:60",
        "08:00:61",
        "8am",
        "invalid",
        "08:00+00:00",
        800,
    ],
)
def test_invalid_time_formats_rejected(bad_time: object) -> None:
    with pytest.raises(ValidationError):
        QuietHoursConfig(start_time=bad_time)  # type: ignore[arg-type]


def test_equal_start_and_end_time_rejected() -> None:
    with pytest.raises(ValidationError, match="must not be equal"):
        QuietHoursConfig(start_time="09:00", end_time="09:00")


@pytest.mark.parametrize("bad_region", ["", "us", "USA", "12", "ZZ"])
def test_invalid_default_region_rejected(bad_region: str) -> None:
    with pytest.raises(ValidationError, match="default_region"):
        QuietHoursConfig(default_region=bad_region)


@pytest.mark.parametrize("bad_tz", ["", "   ", "Mars/Olympus_Mons", "Not/AZone"])
def test_invalid_fallback_timezone_rejected(bad_tz: str) -> None:
    with pytest.raises(ValidationError, match="fallback_timezone"):
        QuietHoursConfig(fallback_timezone=bad_tz)


@pytest.mark.parametrize(
    ("max_attempts", "window_hours"),
    [
        (0, 24),
        (-1, 24),
        (3, 0),
        (3, -12),
    ],
)
def test_non_positive_frequency_caps_rejected(max_attempts: int, window_hours: int) -> None:
    with pytest.raises(ValidationError):
        FrequencyCapConfig(max_attempts=max_attempts, window_hours=window_hours)


def test_missing_policy_file_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_policy(tmp_path / "does_not_exist.yaml")


def test_non_mapping_or_invalid_yaml_raises_value_error(tmp_path: Path) -> None:
    list_yaml = tmp_path / "list.yaml"
    list_yaml.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="top-level YAML mapping"):
        load_policy(list_yaml)

    empty_yaml = tmp_path / "empty.yaml"
    empty_yaml.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="top-level YAML mapping"):
        load_policy(empty_yaml)

    malformed_yaml = tmp_path / "malformed.yaml"
    malformed_yaml.write_text("quiet_hours: [\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid YAML syntax"):
        load_policy(malformed_yaml)


def test_domain_models_and_scrub_finding_privacy() -> None:
    policy = PolicyConfig()
    assert policy.fail_closed is True

    req = GateRequest(phone_number="+14155552671")
    assert req.channel == Channel.VOICE
    assert req.record_attempt is True
    assert req.metadata == {}

    now = datetime(2026, 5, 1, 16, 0, tzinfo=UTC)
    decision = GateDecision(
        allowed=True,
        status=DecisionStatus.ALLOWED,
        masked_phone="+1415***2671",
        channel=Channel.SMS,
        rule_triggered=RuleTriggered.NONE,
        reason="All compliance checks passed.",
        recipient_timezone="America/Los_Angeles",
        recipient_local_time="09:00:00",
        attempts_in_window=1,
        audit_id=42,
        evaluated_at_utc=now,
    )
    assert decision.status == "ALLOWED"
    assert decision.channel == "sms"

    assert set(ScrubFinding.model_fields.keys()) == {
        "pii_type",
        "replacement",
        "start",
        "end",
    }
