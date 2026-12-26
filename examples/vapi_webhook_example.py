"""Multi-provider AI voice/SMS webhook example (Vapi, Retell AI, Twilio, n8n, GoHighLevel).

Exposes FastAPI webhook endpoints backed by ``CallGate``:
- ``POST /webhooks/voice``: Unified webhook router inspecting provider payloads:
  - Pre-call outbound gating (Vapi ``assistant-request``, Retell ``pre_dial``/``call_outbound``,
    Twilio outbound dial hooks, n8n & GoHighLevel ``pre_call`` webhooks).
  - Post-call transcript PII redaction (Vapi ``end-of-call-report``, Retell ``call_analyzed`` /
    ``call_ended``, Twilio transcription callbacks, n8n & GoHighLevel ``end_of_call`` payloads).
  - DNC opt-out webhooks (``opt_out`` / ``dnc`` events).
- ``POST /webhooks/pre-call``: Dedicated pre-dial compliance gate endpoint.
- ``POST /webhooks/end-of-call``: Dedicated post-call transcript & summary PII scrubber.

Run the offline self-test demo (uses a temporary SQLite DB, leaves no files behind):
    python examples/vapi_webhook_example.py --demo
"""

from __future__ import annotations

import argparse
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from callgate.config import PolicyConfig
from callgate.models import Channel, DecisionStatus
from callgate.sdk import CallGate
from callgate.server import register_sanitized_error_handlers


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _extract_event_type(payload: dict[str, Any]) -> str:
    """Normalize event type across Vapi, Retell AI, Twilio, n8n, and GoHighLevel."""
    message = _as_dict(payload.get("message"))
    if isinstance(message.get("type"), str):
        return message["type"].strip().lower()

    for key in ("event", "event_type", "type"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()

    if "TranscriptionText" in payload or "transcript" in payload:
        return "end-of-call-report"
    return "assistant-request"


def _extract_phone_number(payload: dict[str, Any]) -> str | None:
    """Extract recipient phone number across Vapi, Retell, Twilio, n8n, and GoHighLevel."""
    message = _as_dict(payload.get("message"))
    vapi_call = _as_dict(message.get("call")) or _as_dict(payload.get("call"))
    customer = _as_dict(vapi_call.get("customer")) or _as_dict(payload.get("customer"))
    contact = _as_dict(payload.get("contact"))

    candidates: tuple[Any, ...] = (
        customer.get("number"),
        vapi_call.get("to_number"),
        payload.get("to_number"),
        payload.get("To"),
        contact.get("phone"),
        payload.get("phone"),
        payload.get("phone_number"),
    )
    for candidate in candidates:
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _extract_channel(payload: dict[str, Any]) -> Channel:
    """Resolve voice vs. SMS channel from webhook payload metadata."""
    raw = str(payload.get("channel", "voice")).strip().lower()
    return Channel.SMS if raw == "sms" else Channel.VOICE


def _extract_reference_time(payload: dict[str, Any]) -> datetime | None:
    """Parse optional deterministic ``reference_time_utc`` field for testing/replay."""
    raw_ts = payload.get("reference_time_utc")
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            return datetime.fromisoformat(raw_ts.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail="Invalid reference_time_utc timestamp.",
            ) from exc
    return None


def _extract_transcript_and_summary(payload: dict[str, Any]) -> tuple[str, str | None]:
    """Extract call transcript and optional summary across voice platforms."""
    message = _as_dict(payload.get("message"))
    artifact = _as_dict(message.get("artifact"))
    analysis = _as_dict(message.get("analysis")) or _as_dict(payload.get("call_analysis"))
    call_obj = _as_dict(payload.get("call"))
    call_obj_analysis = _as_dict(call_obj.get("call_analysis"))

    transcript_candidates: tuple[Any, ...] = (
        message.get("transcript"),
        artifact.get("transcript"),
        call_obj.get("transcript"),
        payload.get("TranscriptionText"),
        payload.get("transcript"),
        payload.get("body"),
    )
    transcript = ""
    for item in transcript_candidates:
        if isinstance(item, str) and item:
            transcript = item
            break

    summary_candidates: tuple[Any, ...] = (
        message.get("summary"),
        analysis.get("summary"),
        analysis.get("call_summary"),
        call_obj_analysis.get("call_summary"),
        payload.get("summary"),
    )
    summary: str | None = None
    for item in summary_candidates:
        if isinstance(item, str) and item:
            summary = item
            break

    return transcript, summary


def create_webhook_app(
    gate: CallGate | None = None,
    *,
    config_path: str | Path | None = None,
    db_path: str | Path | None = None,
) -> FastAPI:
    """Create a FastAPI multi-provider voice/SMS compliance webhook service."""
    active_gate = gate if gate is not None else CallGate(config_path=config_path, db_path=db_path)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await active_gate.initialize()
        yield

    webhook_app = FastAPI(
        title="CallGate AI Webhook Adapter",
        description=(
            "Pre-call TCPA/DNC gate and post-call PII transcript scrubber for "
            "Vapi, Retell AI, Twilio, n8n, and GoHighLevel."
        ),
        lifespan=lifespan,
    )
    register_sanitized_error_handlers(webhook_app)
    webhook_app.state.callgate = active_gate

    @webhook_app.post("/webhooks/pre-call")
    async def pre_call_gate(payload: dict[str, Any]) -> dict[str, Any]:
        phone = _extract_phone_number(payload)
        if phone is None:
            raise HTTPException(status_code=422, detail="Missing recipient phone field in payload.")

        decision = await active_gate.check(
            phone,
            channel=_extract_channel(payload),
            agent_id=str(payload.get("agent_id") or "webhook-agent"),
            reference_time_utc=_extract_reference_time(payload),
        )
        if decision.status == DecisionStatus.BLOCKED:
            return {
                "allowed": False,
                "status": decision.status,
                "masked_phone": decision.masked_phone,
                "rule_triggered": decision.rule_triggered,
                "reason": decision.reason,
                # Vapi assistant-request error field aborts call dispatch cleanly:
                "error": f"CallGate blocked outbound call ({decision.rule_triggered}).",
            }

        return {
            "allowed": True,
            "status": decision.status,
            "masked_phone": decision.masked_phone,
            "recipient_timezone": decision.recipient_timezone,
            "recipient_local_time": decision.recipient_local_time,
            "audit_id": decision.audit_id,
        }

    @webhook_app.post("/webhooks/end-of-call")
    async def end_of_call_scrub(payload: dict[str, Any]) -> dict[str, Any]:
        transcript, summary = _extract_transcript_and_summary(payload)
        transcript_result = await active_gate.scrub(transcript)
        summary_result = await active_gate.scrub(summary) if summary is not None else None

        pii_types = set(transcript_result.pii_types_found)
        total_redactions = transcript_result.redaction_count
        if summary_result is not None:
            pii_types.update(summary_result.pii_types_found)
            total_redactions += summary_result.redaction_count

        return {
            "scrubbed_transcript": transcript_result.scrubbed_text,
            "scrubbed_summary": summary_result.scrubbed_text if summary_result else None,
            "redaction_count": total_redactions,
            "pii_types_found": sorted(pii_types),
        }

    @webhook_app.post("/webhooks/voice")
    async def unified_voice_webhook(payload: dict[str, Any]) -> dict[str, Any]:
        event_type = _extract_event_type(payload)

        if event_type in {
            "assistant-request",
            "pre_call",
            "pre-call",
            "pre_dial",
            "call_outbound",
        }:
            return await pre_call_gate(payload)

        if event_type in {
            "end-of-call-report",
            "end_of_call",
            "call_ended",
            "call_analyzed",
            "transcription",
        }:
            return await end_of_call_scrub(payload)

        if event_type in {"opt_out", "dnc", "dnc-add"}:
            phone = _extract_phone_number(payload)
            if phone is None:
                raise HTTPException(
                    status_code=422, detail="Missing recipient phone field in opt-out payload."
                )
            try:
                entry = await active_gate.add_dnc(
                    phone,
                    reason=str(payload.get("reason") or "webhook_opt_out"),
                    source=str(payload.get("source") or "voice_webhook"),
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=422,
                    detail="Invalid phone number; cannot register DNC opt-out.",
                ) from exc
            return {
                "status": "DNC_REGISTERED",
                "masked_phone": entry.masked_phone,
                "phone_hash_prefix": entry.phone_hash[:16],
            }

        return {"status": "ignored"}

    return webhook_app


def run_demo() -> None:
    """Run an offline end-to-end verification of Vapi, Retell, and GHL/n8n webhook payloads."""
    with tempfile.TemporaryDirectory(prefix="callgate_webhook_") as tmp_dir:
        db_path = Path(tmp_dir) / "webhooks_demo.db"
        gate = CallGate(policy=PolicyConfig(database_path=str(db_path)), db_path=db_path)
        webhook_app = create_webhook_app(gate=gate)

        with TestClient(webhook_app) as client:
            # 1) Vapi assistant-request during allowed NYC local business hours
            vapi_allow = client.post(
                "/webhooks/voice",
                json={
                    "reference_time_utc": "2026-01-15T15:00:00Z",
                    "message": {
                        "type": "assistant-request",
                        "call": {"customer": {"number": "+12125550143"}},
                    },
                },
            ).json()
            print(f"[1] Vapi assistant-request (NYC 10:00 EST): {vapi_allow}")

            # 2) GoHighLevel / n8n pre_call webhook during SF quiet hours (05:30 PST)
            ghl_block = client.post(
                "/webhooks/voice",
                json={
                    "event_type": "pre_call",
                    "reference_time_utc": "2026-01-15T13:30:00Z",
                    "contact": {"phone": "+14155552671"},
                },
            ).json()
            print(f"[2] GoHighLevel/n8n pre_call (SF 05:30 PST): {ghl_block}")

            # 3) Vapi end-of-call-report with raw PII scrubbed before CRM ingestion
            vapi_eoc = client.post(
                "/webhooks/voice",
                json={
                    "message": {
                        "type": "end-of-call-report",
                        "transcript": (
                            "Agent: Please confirm details. "
                            "User: SSN 123-45-6789 and Visa 4111-1111-1111-1111."
                        ),
                        "summary": "Customer gave routing 021000021 for autopay.",
                    }
                },
            ).json()
            print(f"[3] Vapi end-of-call-report scrubbed: {vapi_eoc}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CallGate AI webhook handler example for Vapi, Retell, Twilio, n8n & GHL."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline self-test with mocked Vapi and GoHighLevel webhook payloads.",
    )
    parser.add_argument("--serve", action="store_true", help="Start live uvicorn webhook server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host when using --serve.")
    parser.add_argument("--port", type=int, default=8090, help="Bind port when using --serve.")
    args = parser.parse_args()

    if args.serve:
        uvicorn.run(create_webhook_app(), host=args.host, port=args.port)
    else:
        run_demo()


if __name__ == "__main__":
    main()
