"""Domain and API Pydantic models for CallGate AI."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Channel(StrEnum):
    """Supported outbound communication channels."""

    VOICE = "voice"
    SMS = "sms"


class DecisionStatus(StrEnum):
    """High-level compliance gate decision outcome."""

    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"


class RuleTriggered(StrEnum):
    """Deterministic compliance rule responsible for a gate decision."""

    NONE = "NONE"
    INVALID_NUMBER = "INVALID_NUMBER"
    TIMEZONE_UNRESOLVED = "TIMEZONE_UNRESOLVED"
    DNC_REGISTRY = "DNC_REGISTRY"
    QUIET_HOURS = "QUIET_HOURS"
    FREQUENCY_CAP = "FREQUENCY_CAP"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class GateRequest(BaseModel):
    """Inbound request payload to evaluate an outbound call or SMS attempt."""

    phone_number: str
    channel: Channel = Channel.VOICE
    agent_id: str | None = None
    reference_time_utc: datetime | None = None
    record_attempt: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class GateDecision(BaseModel):
    """Deterministic compliance decision returned by the CallGate engine."""

    allowed: bool
    status: DecisionStatus
    masked_phone: str
    channel: Channel
    rule_triggered: RuleTriggered
    reason: str
    recipient_timezone: str | None = None
    recipient_local_time: str | None = None
    attempts_in_window: int = 0
    audit_id: int | None = None
    evaluated_at_utc: datetime


class DncAddRequest(BaseModel):
    """Request payload to register a phone number on the Do-Not-Call list."""

    phone_number: str
    reason: str = "user_opt_out"
    source: str = "api"


class DncEntry(BaseModel):
    """Privacy-preserving Do-Not-Call registry entry (stores hash + mask, never raw PII)."""

    phone_hash: str
    masked_phone: str
    reason: str
    source: str
    created_at_utc: str


class ScrubRequest(BaseModel):
    """Request payload containing transcript or prompt text to scrub for PII."""

    text: str


class ScrubFinding(BaseModel):
    """Metadata for a single PII redaction span (never contains raw sensitive text)."""

    pii_type: Literal["SSN", "CREDIT_CARD", "ROUTING_NUMBER"]
    replacement: str
    start: int
    end: int


class ScrubResult(BaseModel):
    """Redacted output and structured findings from the deterministic PII scrubber."""

    scrubbed_text: str
    redaction_count: int
    pii_types_found: list[str]
    findings: list[ScrubFinding]


class AuditRecord(BaseModel):
    """Immutable compliance audit log record."""

    id: int
    timestamp_utc: str
    status: DecisionStatus
    masked_phone: str
    channel: str
    rule_triggered: str
    reason: str
    recipient_timezone: str | None = None
    recipient_local_time: str | None = None
    agent_id: str | None = None
