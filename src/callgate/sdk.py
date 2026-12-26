"""High-level Python SDK facade for CallGate AI."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Self

from callgate.config import PolicyConfig, load_policy
from callgate.models import (
    AuditRecord,
    Channel,
    DncEntry,
    GateDecision,
    GateRequest,
    ScrubResult,
)
from callgate.rules import RuleEngine, normalize_phone
from callgate.scrubber import PIIScrubber
from callgate.store import ComplianceStore

_DEFAULT_CONFIG_PATH = Path("callgate.yaml")


class CallGate:
    """Unified SDK wrapping policy loading, compliance store, rule engine, and scrubber."""

    def __init__(
        self,
        policy: PolicyConfig | None = None,
        *,
        config_path: str | Path | None = None,
        db_path: str | Path | None = None,
    ) -> None:
        if policy is not None:
            resolved_policy = policy
        elif config_path is not None:
            resolved_policy = load_policy(config_path)
        elif _DEFAULT_CONFIG_PATH.is_file():
            resolved_policy = load_policy(_DEFAULT_CONFIG_PATH)
        else:
            resolved_policy = PolicyConfig()

        if db_path is not None:
            resolved_policy = resolved_policy.model_copy(update={"database_path": str(db_path)})

        self.policy = resolved_policy
        self.store = ComplianceStore(self.policy.database_path)
        self.engine = RuleEngine(self.policy, self.store)
        self.scrubber = PIIScrubber(self.policy.scrubbers)

    async def __aenter__(self) -> Self:
        await self.initialize()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None

    async def initialize(self) -> None:
        """Initialize the underlying SQLite compliance store."""
        await self.store.initialize()

    def _normalize_or_raise(self, phone_number: str) -> str:
        e164 = normalize_phone(
            phone_number,
            default_region=self.policy.quiet_hours.default_region,
        )
        if e164 is None:
            raise ValueError("Invalid phone number; could not normalize to E.164.")
        return e164

    async def check(
        self,
        phone_number: str,
        channel: Channel = Channel.VOICE,
        *,
        agent_id: str | None = None,
        reference_time_utc: datetime | None = None,
        record_attempt: bool = True,
        metadata: dict[str, Any] | None = None,
    ) -> GateDecision:
        """Asynchronously evaluate whether an outbound call or SMS is compliant."""
        request = GateRequest(
            phone_number=phone_number,
            channel=channel,
            agent_id=agent_id,
            reference_time_utc=reference_time_utc,
            record_attempt=record_attempt,
            metadata={} if metadata is None else metadata,
        )
        return await self.check_request(request)

    async def check_request(self, request: GateRequest) -> GateDecision:
        """Asynchronously evaluate a ``GateRequest`` through the deterministic rule engine."""
        return await self.engine.evaluate(request)

    async def scrub(self, text: str) -> ScrubResult:
        """Redact configured sensitive PII patterns from transcript or prompt text."""
        return self.scrubber.scrub(text)

    async def add_dnc(
        self,
        phone_number: str,
        reason: str = "user_opt_out",
        source: str = "sdk",
    ) -> DncEntry:
        """Normalize and add a phone number to the hashed Do-Not-Call registry."""
        e164 = self._normalize_or_raise(phone_number)
        return await self.store.add_dnc(e164, reason=reason, source=source)

    async def list_audit_logs(self, limit: int = 25) -> list[AuditRecord]:
        """Return the most recent immutable compliance audit records."""
        return await self.store.list_audit_logs(limit=limit)

    def check_sync(
        self,
        phone_number: str,
        channel: Channel = Channel.VOICE,
        *,
        agent_id: str | None = None,
        reference_time_utc: datetime | None = None,
        record_attempt: bool = True,
        metadata: dict[str, Any] | None = None,
    ) -> GateDecision:
        """Synchronously evaluate whether an outbound call or SMS is compliant."""
        request = GateRequest(
            phone_number=phone_number,
            channel=channel,
            agent_id=agent_id,
            reference_time_utc=reference_time_utc,
            record_attempt=record_attempt,
            metadata={} if metadata is None else metadata,
        )
        return self.engine.evaluate_sync(request)

    def add_dnc_sync(
        self,
        phone_number: str,
        reason: str = "user_opt_out",
        source: str = "sdk",
    ) -> DncEntry:
        """Synchronously normalize and add a phone number to the DNC registry."""
        e164 = self._normalize_or_raise(phone_number)
        return self.store.add_dnc_sync(e164, reason=reason, source=source)

    def list_audit_logs_sync(self, limit: int = 25) -> list[AuditRecord]:
        """Synchronously return the most recent immutable compliance audit records."""
        return self.store.list_audit_logs_sync(limit=limit)
