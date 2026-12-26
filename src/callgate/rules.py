"""Deterministic phone normalization, timezone resolution, and compliance rule engine."""

from __future__ import annotations

import re
import unicodedata
from datetime import UTC, datetime, time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat
from phonenumbers import timezone as pn_timezone

from callgate.config import PolicyConfig
from callgate.models import DecisionStatus, GateDecision, GateRequest, RuleTriggered
from callgate.store import ComplianceStore, mask_phone

_EXT_RE = re.compile(
    r"(?: *; *ext *= *\d+| *(?:, *)?(?:extension|ext\.?|x\.?|#) *[:.=-]? *\d+) *$",
    re.IGNORECASE,
)
_ALLOWED_PHONE_CHARS_RE = re.compile(r"^\+?[\d ().-]+$")
_MULTISPACE_RE = re.compile(r" +")
_MAX_RAW_PHONE_LEN = 4096
_MAX_CLEANED_PHONE_LEN = 128
_ALLOWED_ASCII_WS = frozenset({" ", "\t", "\n", "\r"})


def _clean_unicode_phone_text(raw: str) -> str:
    """Remove invisible Unicode format characters and normalize safe whitespace."""
    chars: list[str] = []
    for ch in raw:
        category = unicodedata.category(ch)
        if category == "Cf":
            continue
        if ch in _ALLOWED_ASCII_WS or category in {"Zs", "Zl", "Zp"}:
            chars.append(" ")
        else:
            chars.append(ch)
    return _MULTISPACE_RE.sub(" ", "".join(chars)).strip(" ")


def normalize_phone(raw: str, default_region: str = "US") -> str | None:
    """Normalize a raw phone string to canonical E.164 or return ``None`` if invalid.

    Handles international ``+`` numbers, ``00`` international prefixes, national numbers
    under ``default_region``, Unicode whitespace/format characters, and trailing phone
    extensions (stripped to the base number to prevent DNC/frequency-cap bypasses).
    """
    if not isinstance(raw, str) or len(raw) > _MAX_RAW_PHONE_LEN:
        return None

    cleaned = _clean_unicode_phone_text(raw)
    if not cleaned or len(cleaned) > _MAX_CLEANED_PHONE_LEN:
        return None

    base = _EXT_RE.sub("", cleaned).strip(" ")
    if not base or not _ALLOWED_PHONE_CHARS_RE.match(base):
        return None

    region = default_region.strip().upper() if isinstance(default_region, str) else "US"
    candidates: list[str] = []

    if base.startswith("00"):
        international_candidate = "+" + base[2:].lstrip(" .-")
        if region == "US":
            candidates.append(international_candidate)
        else:
            candidates.append(base)
            candidates.append(international_candidate)
    else:
        candidates.append(base)

    for candidate in candidates:
        try:
            parsed = phonenumbers.parse(candidate, region)
        except NumberParseException:
            continue
        if not phonenumbers.is_possible_number(parsed):
            continue
        if not phonenumbers.is_valid_number(parsed):
            continue
        return phonenumbers.format_number(parsed, PhoneNumberFormat.E164)

    return None


def resolve_timezones(
    e164: str,
    default_region: str = "US",
    fallback_timezone: str | None = None,
) -> list[str]:
    """Resolve candidate IANA timezones for an E.164 phone number.

    Filters out ``"Etc/Unknown"``. Falls back to ``[fallback_timezone]`` if configured
    and no concrete timezone was resolved; otherwise returns ``[]``.
    """
    region = default_region.strip().upper() if isinstance(default_region, str) else "US"
    zones: list[str] = []
    try:
        parsed = phonenumbers.parse(e164, region)
        if phonenumbers.is_possible_number(parsed) and phonenumbers.is_valid_number(parsed):
            raw_zones = pn_timezone.time_zones_for_number(parsed)
            zones = sorted({tz for tz in raw_zones if tz and tz != "Etc/Unknown"})
    except NumberParseException:
        zones = []

    if not zones and fallback_timezone:
        return [fallback_timezone]
    return zones


def is_within_quiet_hours(local_t: time, start_t: time, end_t: time) -> bool:
    """Return ``True`` when ``local_t`` falls inside quiet hours (outside allowed window).

    ``start_t`` to ``end_t`` defines the **allowed** local calling window:
    - If ``start_t < end_t``: allowed when ``start_t <= local_t < end_t``.
    - If ``start_t > end_t`` (overnight allowed window): allowed when
      ``local_t >= start_t or local_t < end_t``.
    - If ``start_t == end_t``: fail closed (quiet hours).
    """
    current = local_t.replace(tzinfo=None)
    start = start_t.replace(tzinfo=None)
    end = end_t.replace(tzinfo=None)

    if start < end:
        return not (start <= current < end)
    if start > end:
        return not (current >= start or current < end)
    return True


def _resolve_now_utc(reference_time_utc: datetime | None) -> datetime:
    if reference_time_utc is None:
        return datetime.now(UTC)
    if reference_time_utc.tzinfo is None:
        return reference_time_utc.replace(tzinfo=UTC)
    return reference_time_utc.astimezone(UTC)


def _build_decision(
    *,
    status: DecisionStatus,
    masked_phone: str,
    request: GateRequest,
    rule_triggered: RuleTriggered,
    reason: str,
    evaluated_at_utc: datetime,
    recipient_timezone: str | None = None,
    recipient_local_time: str | None = None,
    attempts_in_window: int = 0,
    audit_id: int | None = None,
) -> GateDecision:
    return GateDecision(
        allowed=(status == DecisionStatus.ALLOWED),
        status=status,
        masked_phone=masked_phone,
        channel=request.channel,
        rule_triggered=rule_triggered,
        reason=reason,
        recipient_timezone=recipient_timezone,
        recipient_local_time=recipient_local_time,
        attempts_in_window=attempts_in_window,
        audit_id=audit_id,
        evaluated_at_utc=evaluated_at_utc,
    )


class RuleEngine:
    """Deterministic TCPA, DNC, quiet-hours, and frequency-cap compliance engine."""

    def __init__(self, policy: PolicyConfig, store: ComplianceStore) -> None:
        self.policy = policy
        self.store = store

    def _evaluate_quiet_hours(
        self,
        e164: str,
        now_utc: datetime,
    ) -> tuple[DecisionStatus | None, RuleTriggered, str, str | None, str | None]:
        """Evaluate local quiet hours across all candidate timezones (fail-closed)."""
        qh = self.policy.quiet_hours
        if not qh.enabled:
            return None, RuleTriggered.NONE, "", None, None

        timezones = resolve_timezones(
            e164,
            default_region=qh.default_region,
            fallback_timezone=qh.fallback_timezone,
        )
        if not timezones:
            if self.policy.fail_closed:
                return (
                    DecisionStatus.BLOCKED,
                    RuleTriggered.TIMEZONE_UNRESOLVED,
                    "Unable to resolve recipient timezone; failing closed.",
                    None,
                    None,
                )
            return None, RuleTriggered.NONE, "", None, None

        first_tz: str | None = None
        first_local_iso: str | None = None

        for tz_name in timezones:
            try:
                zone = ZoneInfo(tz_name)
            except (ZoneInfoNotFoundError, KeyError, ValueError):
                if self.policy.fail_closed:
                    return (
                        DecisionStatus.BLOCKED,
                        RuleTriggered.TIMEZONE_UNRESOLVED,
                        "Resolved timezone could not be loaded; failing closed.",
                        tz_name,
                        None,
                    )
                continue

            local_dt = now_utc.astimezone(zone)
            local_iso = local_dt.isoformat(timespec="seconds")
            if first_tz is None:
                first_tz = tz_name
                first_local_iso = local_iso

            if is_within_quiet_hours(local_dt.time(), qh.start_time, qh.end_time):
                return (
                    DecisionStatus.BLOCKED,
                    RuleTriggered.QUIET_HOURS,
                    (
                        f"Local time {local_dt.strftime('%H:%M')} in {tz_name} is outside "
                        f"the allowed calling window "
                        f"({qh.start_time.strftime('%H:%M')}-{qh.end_time.strftime('%H:%M')})."
                    ),
                    tz_name,
                    local_iso,
                )

        if first_tz is None and self.policy.fail_closed:
            return (
                DecisionStatus.BLOCKED,
                RuleTriggered.TIMEZONE_UNRESOLVED,
                "Unable to resolve recipient timezone; failing closed.",
                None,
                None,
            )

        return None, RuleTriggered.NONE, "", first_tz, first_local_iso

    async def _persist_decision_async(
        self,
        decision: GateDecision,
        agent_id: str | None,
    ) -> GateDecision:
        audit_id = await self.store.append_audit(
            status=decision.status,
            masked_phone=decision.masked_phone,
            channel=decision.channel,
            rule_triggered=decision.rule_triggered,
            reason=decision.reason,
            recipient_timezone=decision.recipient_timezone,
            recipient_local_time=decision.recipient_local_time,
            agent_id=agent_id,
            timestamp_utc=decision.evaluated_at_utc,
        )
        return decision.model_copy(update={"audit_id": audit_id})

    def _persist_decision_sync(
        self,
        decision: GateDecision,
        agent_id: str | None,
    ) -> GateDecision:
        audit_id = self.store.append_audit_sync(
            status=decision.status,
            masked_phone=decision.masked_phone,
            channel=decision.channel,
            rule_triggered=decision.rule_triggered,
            reason=decision.reason,
            recipient_timezone=decision.recipient_timezone,
            recipient_local_time=decision.recipient_local_time,
            agent_id=agent_id,
            timestamp_utc=decision.evaluated_at_utc,
        )
        return decision.model_copy(update={"audit_id": audit_id})

    async def evaluate(self, request: GateRequest) -> GateDecision:
        """Asynchronously evaluate a compliance gate request and append an audit record."""
        now_utc = _resolve_now_utc(request.reference_time_utc)
        masked = "<invalid>"
        recipient_tz: str | None = None
        recipient_local: str | None = None
        attempts_in_window = 0

        try:
            e164 = normalize_phone(
                request.phone_number,
                default_region=self.policy.quiet_hours.default_region,
            )
            if e164 is None:
                decision = _build_decision(
                    status=DecisionStatus.BLOCKED,
                    masked_phone="<invalid>",
                    request=request,
                    rule_triggered=RuleTriggered.INVALID_NUMBER,
                    reason="Phone number is invalid or could not be normalized to E.164.",
                    evaluated_at_utc=now_utc,
                )
                return await self._persist_decision_async(decision, request.agent_id)

            masked = mask_phone(e164)

            if await self.store.is_dnc(e164):
                decision = _build_decision(
                    status=DecisionStatus.BLOCKED,
                    masked_phone=masked,
                    request=request,
                    rule_triggered=RuleTriggered.DNC_REGISTRY,
                    reason="Recipient phone number is registered on the Do-Not-Call (DNC) list.",
                    evaluated_at_utc=now_utc,
                )
                return await self._persist_decision_async(decision, request.agent_id)

            qh_status, qh_rule, qh_reason, recipient_tz, recipient_local = (
                self._evaluate_quiet_hours(e164, now_utc)
            )
            if qh_status == DecisionStatus.BLOCKED:
                decision = _build_decision(
                    status=DecisionStatus.BLOCKED,
                    masked_phone=masked,
                    request=request,
                    rule_triggered=qh_rule,
                    reason=qh_reason,
                    evaluated_at_utc=now_utc,
                    recipient_timezone=recipient_tz,
                    recipient_local_time=recipient_local,
                )
                return await self._persist_decision_async(decision, request.agent_id)

            fc = self.policy.frequency_cap
            if fc.enabled:
                allowed, attempts_in_window = await self.store.check_and_record_attempt(
                    e164=e164,
                    channel=request.channel,
                    now_utc=now_utc,
                    max_attempts=fc.max_attempts,
                    window_hours=fc.window_hours,
                    record_attempt=request.record_attempt,
                )
                if not allowed:
                    decision = _build_decision(
                        status=DecisionStatus.BLOCKED,
                        masked_phone=masked,
                        request=request,
                        rule_triggered=RuleTriggered.FREQUENCY_CAP,
                        reason=(
                            f"Frequency cap exceeded: {attempts_in_window}/{fc.max_attempts} "
                            f"attempts within trailing {fc.window_hours}h window."
                        ),
                        evaluated_at_utc=now_utc,
                        recipient_timezone=recipient_tz,
                        recipient_local_time=recipient_local,
                        attempts_in_window=attempts_in_window,
                    )
                    return await self._persist_decision_async(decision, request.agent_id)
            elif request.record_attempt:
                await self.store.record_attempt(
                    e164=e164,
                    channel=request.channel,
                    attempted_at_utc=now_utc,
                )

            decision = _build_decision(
                status=DecisionStatus.ALLOWED,
                masked_phone=masked,
                request=request,
                rule_triggered=RuleTriggered.NONE,
                reason="All compliance checks passed.",
                evaluated_at_utc=now_utc,
                recipient_timezone=recipient_tz,
                recipient_local_time=recipient_local,
                attempts_in_window=attempts_in_window,
            )
            return await self._persist_decision_async(decision, request.agent_id)
        except Exception:
            if not self.policy.fail_closed:
                raise
            decision = _build_decision(
                status=DecisionStatus.BLOCKED,
                masked_phone=masked,
                request=request,
                rule_triggered=RuleTriggered.INTERNAL_ERROR,
                reason="Internal compliance evaluation error; failing closed.",
                evaluated_at_utc=now_utc,
                recipient_timezone=recipient_tz,
                recipient_local_time=recipient_local,
                attempts_in_window=attempts_in_window,
            )
            try:
                return await self._persist_decision_async(decision, request.agent_id)
            except Exception:
                return decision

    def evaluate_sync(self, request: GateRequest) -> GateDecision:
        """Synchronously evaluate a compliance gate request and append an audit record."""
        now_utc = _resolve_now_utc(request.reference_time_utc)
        masked = "<invalid>"
        recipient_tz: str | None = None
        recipient_local: str | None = None
        attempts_in_window = 0

        try:
            e164 = normalize_phone(
                request.phone_number,
                default_region=self.policy.quiet_hours.default_region,
            )
            if e164 is None:
                decision = _build_decision(
                    status=DecisionStatus.BLOCKED,
                    masked_phone="<invalid>",
                    request=request,
                    rule_triggered=RuleTriggered.INVALID_NUMBER,
                    reason="Phone number is invalid or could not be normalized to E.164.",
                    evaluated_at_utc=now_utc,
                )
                return self._persist_decision_sync(decision, request.agent_id)

            masked = mask_phone(e164)

            if self.store.is_dnc_sync(e164):
                decision = _build_decision(
                    status=DecisionStatus.BLOCKED,
                    masked_phone=masked,
                    request=request,
                    rule_triggered=RuleTriggered.DNC_REGISTRY,
                    reason="Recipient phone number is registered on the Do-Not-Call (DNC) list.",
                    evaluated_at_utc=now_utc,
                )
                return self._persist_decision_sync(decision, request.agent_id)

            qh_status, qh_rule, qh_reason, recipient_tz, recipient_local = (
                self._evaluate_quiet_hours(e164, now_utc)
            )
            if qh_status == DecisionStatus.BLOCKED:
                decision = _build_decision(
                    status=DecisionStatus.BLOCKED,
                    masked_phone=masked,
                    request=request,
                    rule_triggered=qh_rule,
                    reason=qh_reason,
                    evaluated_at_utc=now_utc,
                    recipient_timezone=recipient_tz,
                    recipient_local_time=recipient_local,
                )
                return self._persist_decision_sync(decision, request.agent_id)

            fc = self.policy.frequency_cap
            if fc.enabled:
                allowed, attempts_in_window = self.store.check_and_record_attempt_sync(
                    e164=e164,
                    channel=request.channel,
                    now_utc=now_utc,
                    max_attempts=fc.max_attempts,
                    window_hours=fc.window_hours,
                    record_attempt=request.record_attempt,
                )
                if not allowed:
                    decision = _build_decision(
                        status=DecisionStatus.BLOCKED,
                        masked_phone=masked,
                        request=request,
                        rule_triggered=RuleTriggered.FREQUENCY_CAP,
                        reason=(
                            f"Frequency cap exceeded: {attempts_in_window}/{fc.max_attempts} "
                            f"attempts within trailing {fc.window_hours}h window."
                        ),
                        evaluated_at_utc=now_utc,
                        recipient_timezone=recipient_tz,
                        recipient_local_time=recipient_local,
                        attempts_in_window=attempts_in_window,
                    )
                    return self._persist_decision_sync(decision, request.agent_id)
            elif request.record_attempt:
                self.store.record_attempt_sync(
                    e164=e164,
                    channel=request.channel,
                    attempted_at_utc=now_utc,
                )

            decision = _build_decision(
                status=DecisionStatus.ALLOWED,
                masked_phone=masked,
                request=request,
                rule_triggered=RuleTriggered.NONE,
                reason="All compliance checks passed.",
                evaluated_at_utc=now_utc,
                recipient_timezone=recipient_tz,
                recipient_local_time=recipient_local,
                attempts_in_window=attempts_in_window,
            )
            return self._persist_decision_sync(decision, request.agent_id)
        except Exception:
            if not self.policy.fail_closed:
                raise
            decision = _build_decision(
                status=DecisionStatus.BLOCKED,
                masked_phone=masked,
                request=request,
                rule_triggered=RuleTriggered.INTERNAL_ERROR,
                reason="Internal compliance evaluation error; failing closed.",
                evaluated_at_utc=now_utc,
                recipient_timezone=recipient_tz,
                recipient_local_time=recipient_local,
                attempts_in_window=attempts_in_window,
            )
            try:
                return self._persist_decision_sync(decision, request.agent_id)
            except Exception:
                return decision
