"""Policy configuration models and YAML loader for CallGate AI."""

from __future__ import annotations

import re
from datetime import time
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import phonenumbers
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_TIME_PATTERN = re.compile(r"^\d{2}:\d{2}(?::\d{2})?$")


class QuietHoursConfig(BaseModel):
    """TCPA / local-timezone permissible calling window configuration.

    Note: ``start_time`` to ``end_time`` represents the ALLOWED local contact window
    (default 08:00 to 21:00 local recipient time per TCPA rules); outside this window
    is treated as quiet hours.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    start_time: time = time(8, 0)
    end_time: time = time(21, 0)
    default_region: str = "US"
    fallback_timezone: str | None = None

    @field_validator("start_time", "end_time", mode="before")
    @classmethod
    def _parse_time(cls, value: Any) -> time:
        if isinstance(value, time):
            if value.tzinfo is not None:
                raise ValueError("Time values must be naive local wall-clock times without offset.")
            return value
        if isinstance(value, str):
            stripped = value.strip()
            if not _TIME_PATTERN.match(stripped):
                raise ValueError("Invalid time format; expected 'HH:MM' or 'HH:MM:SS'.")
            try:
                return time.fromisoformat(stripped)
            except ValueError as exc:
                raise ValueError(
                    "Invalid clock time; expected valid 24-hour 'HH:MM' or 'HH:MM:SS'."
                ) from exc
        raise ValueError(f"Expected time string 'HH:MM' or 'HH:MM:SS', got {type(value).__name__}.")

    @field_validator("default_region")
    @classmethod
    def _validate_default_region(cls, value: str) -> str:
        if (
            not value
            or not value.isascii()
            or not value.isalpha()
            or not value.isupper()
            or value not in phonenumbers.SUPPORTED_REGIONS
        ):
            raise ValueError(
                "Invalid default_region; must be a valid uppercase ISO 3166-1 "
                "alpha-2 region code (e.g. 'US', 'CA', 'GB')."
            )
        return value

    @field_validator("fallback_timezone")
    @classmethod
    def _validate_fallback_timezone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("fallback_timezone must be null or a valid IANA timezone name.")
        try:
            ZoneInfo(stripped)
        except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
            raise ValueError("Invalid IANA timezone for fallback_timezone.") from exc
        return stripped

    @model_validator(mode="after")
    def _validate_window(self) -> QuietHoursConfig:
        if self.start_time == self.end_time:
            raise ValueError("quiet_hours.start_time and quiet_hours.end_time must not be equal.")
        return self


class FrequencyCapConfig(BaseModel):
    """Outbound contact attempt frequency cap configuration."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    max_attempts: int = Field(default=3, ge=1)
    window_hours: int = Field(default=24, ge=1)


class ScrubberConfig(BaseModel):
    """Deterministic PII redaction toggles for transcript/prompt scrubbing."""

    model_config = ConfigDict(extra="forbid")

    ssn: bool = True
    credit_card: bool = True
    routing_number: bool = True


class PolicyConfig(BaseModel):
    """Top-level CallGate AI policy configuration."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1.0"
    database_path: str = "callgate.db"
    quiet_hours: QuietHoursConfig = Field(default_factory=QuietHoursConfig)
    frequency_cap: FrequencyCapConfig = Field(default_factory=FrequencyCapConfig)
    scrubbers: ScrubberConfig = Field(default_factory=ScrubberConfig)
    fail_closed: bool = True

    @field_validator("version", "database_path")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty.")
        return stripped


def load_policy(path: str | Path = "callgate.yaml") -> PolicyConfig:
    """Load and validate a CallGate policy YAML file."""
    policy_path = Path(path)
    if not policy_path.exists():
        raise FileNotFoundError(f"Policy configuration file not found: {policy_path}")
    if not policy_path.is_file():
        raise ValueError(f"Policy configuration path is not a file: {policy_path}")

    raw_text = policy_path.read_text(encoding="utf-8")
    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML syntax in policy file {policy_path}.") from exc

    if not isinstance(parsed, dict):
        raise ValueError(
            f"Policy file {policy_path} must contain a top-level YAML mapping, "
            f"got {type(parsed).__name__}."
        )

    return PolicyConfig.model_validate(parsed)
