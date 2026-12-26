"""LiveKit AI Voice Agent integration example for CallGate AI.

Demonstrates how a LiveKit outbound voice agent enforces deterministic compliance:
1. Pre-dial SIP gating: Calls ``await gate.check(...)`` before dispatching an outbound
   LiveKit SIP participant (``CreateSIPParticipant``), blocking calls outside recipient
   local calling hours (TCPA 08:00-21:00), numbers on the hashed DNC registry, or numbers
   exceeding the rolling 24h frequency cap.
2. Real-time transcript PII scrubbing: Scrubs user/agent utterances with ``gate.scrub(...)``
   before storing transcripts in LLM conversation memory, vector stores, or CRM notes.
3. Spoken DNC opt-out capture: Immediately hashes and registers opt-out requests via
   ``await gate.add_dnc(...)`` without persisting raw phone numbers.

Run the self-contained dry-run (no LiveKit installation or credentials required):
    python examples/livekit_example.py --demo
"""

from __future__ import annotations

import argparse
import asyncio
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from callgate.config import PolicyConfig
from callgate.models import Channel, DecisionStatus, GateDecision, ScrubResult
from callgate.sdk import CallGate


class LiveKitSipDispatcher(Protocol):
    """Minimal protocol wrapping LiveKit's ``api.LiveKitAPI().sip.create_sip_participant``."""

    async def create_sip_participant(
        self,
        *,
        sip_trunk_id: str,
        sip_call_to: str,
        room_name: str,
        participant_identity: str,
    ) -> dict[str, str]:
        """Dispatch an outbound SIP call into a LiveKit room."""


@dataclass
class MockLiveKitSipDispatcher:
    """In-memory mock of LiveKit's SIP participant API for offline testing and demos.

    Note: Stores only masked/non-PII dispatch metadata so logs never retain raw phone numbers.
    """

    dispatched_rooms: list[str] = field(default_factory=list)

    async def create_sip_participant(
        self,
        *,
        sip_trunk_id: str,
        sip_call_to: str,
        room_name: str,
        participant_identity: str,
    ) -> dict[str, str]:
        # Intentionally avoid logging or storing raw ``sip_call_to``.
        _ = sip_call_to
        self.dispatched_rooms.append(room_name)
        return {
            "participant_id": f"PA_{len(self.dispatched_rooms):04d}",
            "participant_identity": participant_identity,
            "room_name": room_name,
            "sip_trunk_id": sip_trunk_id,
            "status": "DIALING",
        }


class CompliantLiveKitVoiceAgent:
    """Wraps outbound LiveKit SIP dialing and live transcript persistence with CallGate."""

    def __init__(
        self,
        gate: CallGate,
        sip_dispatcher: LiveKitSipDispatcher,
        *,
        sip_trunk_id: str = "ST_outbound_prod",
        agent_id: str = "livekit-outbound-agent-1",
    ) -> None:
        self.gate = gate
        self.sip_dispatcher = sip_dispatcher
        self.sip_trunk_id = sip_trunk_id
        self.agent_id = agent_id
        self.safe_memory_transcript: list[dict[str, Any]] = []

    async def dial_lead(
        self,
        *,
        lead_id: str,
        phone_number: str,
        room_name: str,
        reference_time_utc: datetime | None = None,
    ) -> tuple[GateDecision, dict[str, str] | None]:
        """Gate an outbound SIP call through CallGate before touching LiveKit SIP trunks."""
        decision = await self.gate.check(
            phone_number,
            channel=Channel.VOICE,
            agent_id=self.agent_id,
            reference_time_utc=reference_time_utc,
            metadata={"lead_id": lead_id, "room_name": room_name},
        )
        if decision.status != DecisionStatus.ALLOWED:
            return decision, None

        sip_session = await self.sip_dispatcher.create_sip_participant(
            sip_trunk_id=self.sip_trunk_id,
            sip_call_to=phone_number,
            room_name=room_name,
            participant_identity=f"lead-{lead_id}",
        )
        return decision, sip_session

    async def record_utterance(self, speaker: str, raw_text: str) -> ScrubResult:
        """Scrub a live STT or LLM utterance before appending to memory or CRM logs."""
        scrubbed = await self.gate.scrub(raw_text)
        self.safe_memory_transcript.append(
            {
                "speaker": speaker,
                "text": scrubbed.scrubbed_text,
                "redactions": scrubbed.redaction_count,
                "pii_types": scrubbed.pii_types_found,
            }
        )
        return scrubbed

    async def handle_spoken_opt_out(self, phone_number: str) -> str:
        """Register a caller's spoken 'do not call me again' request in the hashed DNC store."""
        entry = await self.gate.add_dnc(
            phone_number,
            reason="spoken_opt_out",
            source=self.agent_id,
        )
        return entry.masked_phone


async def run_demo() -> None:
    """Execute a deterministic end-to-end LiveKit compliance dry-run in a temporary DB."""
    with tempfile.TemporaryDirectory(prefix="callgate_livekit_") as tmp_dir:
        db_path = Path(tmp_dir) / "livekit_demo.db"
        policy = PolicyConfig(database_path=str(db_path))
        dispatcher = MockLiveKitSipDispatcher()

        async with CallGate(policy=policy, db_path=db_path) as gate:
            agent = CompliantLiveKitVoiceAgent(gate=gate, sip_dispatcher=dispatcher)

            # 1) 13:30 UTC -> 08:30 EST in New York (ALLOWED)
            morning_utc = datetime(2026, 1, 15, 13, 30, tzinfo=UTC)
            nyc_decision, nyc_sip = await agent.dial_lead(
                lead_id="L-1001",
                phone_number="+12125550143",
                room_name="outbound-lead-1001",
                reference_time_utc=morning_utc,
            )
            print(
                f"[1] NYC SIP Dial -> {nyc_decision.status} "
                f"(masked={nyc_decision.masked_phone}, tz={nyc_decision.recipient_timezone}, "
                f"room={nyc_sip['room_name'] if nyc_sip else 'NONE'})"
            )

            # 2) 13:30 UTC -> 05:30 PST in San Francisco (BLOCKED by TCPA quiet hours)
            sf_decision, sf_sip = await agent.dial_lead(
                lead_id="L-1002",
                phone_number="+14155552671",
                room_name="outbound-lead-1002",
                reference_time_utc=morning_utc,
            )
            print(
                f"[2] SF Early-Morning SIP Dial -> {sf_decision.status} "
                f"(rule={sf_decision.rule_triggered}, masked={sf_decision.masked_phone}, "
                f"dispatched={sf_sip is not None})"
            )

            # 3) Live transcript PII scrubbing during the active NYC call
            scrub_result = await agent.record_utterance(
                speaker="caller",
                raw_text=(
                    "Sure, verify my SSN 123-45-6789 and bill card "
                    "4111 1111 1111 1111 or routing 021000021."
                ),
            )
            print(
                f"[3] Scrubbed Live Transcript ({scrub_result.redaction_count} redactions, "
                f"types={scrub_result.pii_types_found}): {scrub_result.scrubbed_text}"
            )

            # 4) Caller asks to opt out -> immediate DNC registration -> subsequent call BLOCKED
            masked_opt_out = await agent.handle_spoken_opt_out("+12125550143")
            followup_decision, _ = await agent.dial_lead(
                lead_id="L-1001",
                phone_number="+12125550143",
                room_name="outbound-lead-1001-retry",
                reference_time_utc=datetime(2026, 1, 15, 16, 0, tzinfo=UTC),
            )
            print(
                f"[4] Post Opt-Out Retry ({masked_opt_out}) -> {followup_decision.status} "
                f"(rule={followup_decision.rule_triggered})"
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CallGate AI + LiveKit Voice Agent outbound compliance & scrubbing example."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline deterministic dry-run using a temporary SQLite database.",
    )
    _ = parser.parse_args()
    asyncio.run(run_demo())


if __name__ == "__main__":
    main()
