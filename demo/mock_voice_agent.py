"""Standalone Voice-Agent Compliance Demo for CallGate AI.

Demonstrates deterministic TCPA quiet-hours, hashed DNC registry, rolling 24h
frequency-cap enforcement, fail-closed invalid number handling, post-call PII
scrubbing, and an append-only SQLite audit log across US timezones at a fixed
reference timestamp (``2026-01-15T14:00:00Z``).

Run directly without leaving any stray ``.db`` files in the workspace:
    python demo/mock_voice_agent.py
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from callgate import __version__
from callgate.config import FrequencyCapConfig, PolicyConfig
from callgate.models import (
    Channel,
    DecisionStatus,
    DncAddRequest,
    DncEntry,
    GateDecision,
    GateRequest,
    ScrubRequest,
    ScrubResult,
)
from callgate.sdk import CallGate
from callgate.server import register_sanitized_error_handlers

DEMO_REFERENCE_TIME_UTC = datetime(2026, 1, 15, 14, 0, 0, tzinfo=UTC)
DEMO_AGENT_ID = "mock-voice-agent-us-v1"

DEMO_NYC_PHONE = "+12125550199"  # 09:00 EST -> ALLOWED
DEMO_SF_PHONE = "+14155552671"  # 06:00 PST -> BLOCKED (QUIET_HOURS)
DEMO_DNC_PHONE = "+13125550144"  # Pre-seeded DNC -> BLOCKED (DNC_REGISTRY)
DEMO_AUSTIN_PHONE = "+17375550188"  # 08:00 CST -> 1-3 ALLOWED, 4 BLOCKED (FREQUENCY_CAP)
DEMO_INVALID_PHONE = "555-CALL-NOW"  # Unparseable -> BLOCKED (INVALID_NUMBER)

DEMO_TRANSCRIPT = (
    "Caller: Yes, my SSN is 123-45-6789. "
    "Please charge Visa 4111-1111-1111-1111 or draft routing number 021000021."
)


def _build_demo_policy(db_path: str | Path) -> PolicyConfig:
    """Create the deterministic policy used across the mock voice-agent demo."""
    return PolicyConfig(
        version="1.0",
        database_path=str(db_path),
        fail_closed=True,
        frequency_cap=FrequencyCapConfig(enabled=True, max_attempts=3, window_hours=24),
    )


def _serialize_decision(
    decision: GateDecision,
    *,
    scenario: str,
    label: str,
) -> dict[str, Any]:
    """Serialize a ``GateDecision`` with scenario metadata into a JSON-safe dict."""
    payload = decision.model_dump(mode="json")
    payload["scenario"] = scenario
    payload["label"] = label
    return payload


def _execute_simulation(db_path: Path) -> dict[str, Any]:
    """Execute all deterministic demo scenarios against ``db_path``."""
    policy = _build_demo_policy(db_path)
    gate = CallGate(policy=policy, db_path=db_path)
    gate.store.initialize_sync()

    # Pre-seed the Chicago opt-out number into the hashed DNC registry.
    dnc_entry = gate.add_dnc_sync(
        DEMO_DNC_PHONE,
        reason="spoken_opt_out",
        source="demo_seed",
    )

    decisions: list[dict[str, Any]] = []

    # 1. NYC recipient (09:00 EST) -> ALLOWED (NONE)
    nyc_decision = gate.check_sync(
        DEMO_NYC_PHONE,
        channel=Channel.VOICE,
        agent_id=DEMO_AGENT_ID,
        reference_time_utc=DEMO_REFERENCE_TIME_UTC,
    )
    nyc_payload = _serialize_decision(
        nyc_decision,
        scenario="nyc_allowed",
        label="NYC (09:00 EST)",
    )
    decisions.append(nyc_payload)

    # 2. San Francisco recipient (06:00 PST) -> BLOCKED (QUIET_HOURS)
    sf_decision = gate.check_sync(
        DEMO_SF_PHONE,
        channel=Channel.VOICE,
        agent_id=DEMO_AGENT_ID,
        reference_time_utc=DEMO_REFERENCE_TIME_UTC,
    )
    sf_payload = _serialize_decision(
        sf_decision,
        scenario="sf_quiet_hours",
        label="San Francisco (06:00 PST)",
    )
    decisions.append(sf_payload)

    # 3. Opted-out DNC customer (Chicago) -> BLOCKED (DNC_REGISTRY)
    dnc_decision = gate.check_sync(
        DEMO_DNC_PHONE,
        channel=Channel.VOICE,
        agent_id=DEMO_AGENT_ID,
        reference_time_utc=DEMO_REFERENCE_TIME_UTC,
    )
    dnc_payload = _serialize_decision(
        dnc_decision,
        scenario="chicago_dnc",
        label="Chicago DNC Opt-Out",
    )
    decisions.append(dnc_payload)

    # 4. Repeated outbound retries to Austin TX (08:00 CST), max_attempts=3
    austin_retries: list[dict[str, Any]] = []
    for attempt_num in range(1, 5):
        retry_decision = gate.check_sync(
            DEMO_AUSTIN_PHONE,
            channel=Channel.VOICE,
            agent_id=DEMO_AGENT_ID,
            reference_time_utc=DEMO_REFERENCE_TIME_UTC,
        )
        retry_payload = _serialize_decision(
            retry_decision,
            scenario=f"austin_retry_{attempt_num}",
            label=f"Austin TX (08:00 CST) #{attempt_num}",
        )
        austin_retries.append(retry_payload)
        decisions.append(retry_payload)

    # 5. Invalid phone number -> BLOCKED (INVALID_NUMBER, fail closed)
    invalid_decision = gate.check_sync(
        DEMO_INVALID_PHONE,
        channel=Channel.VOICE,
        agent_id=DEMO_AGENT_ID,
        reference_time_utc=DEMO_REFERENCE_TIME_UTC,
    )
    invalid_payload = _serialize_decision(
        invalid_decision,
        scenario="invalid_number",
        label="Invalid Number (Fail Closed)",
    )
    decisions.append(invalid_payload)

    # 6. Post-call transcript PII scrubbing before CRM/LLM persistence
    scrub_result = gate.scrubber.scrub(DEMO_TRANSCRIPT)
    scrub_payload = scrub_result.model_dump(mode="json")

    audit_records = gate.list_audit_logs_sync(limit=50)
    allowed_count = sum(1 for r in audit_records if r.status == DecisionStatus.ALLOWED)
    blocked_count = sum(1 for r in audit_records if r.status == DecisionStatus.BLOCKED)

    return {
        "reference_time_utc": DEMO_REFERENCE_TIME_UTC.isoformat().replace("+00:00", "Z"),
        "agent_id": DEMO_AGENT_ID,
        "policy": {
            "quiet_hours_start": policy.quiet_hours.start_time.strftime("%H:%M"),
            "quiet_hours_end": policy.quiet_hours.end_time.strftime("%H:%M"),
            "max_attempts": policy.frequency_cap.max_attempts,
            "window_hours": policy.frequency_cap.window_hours,
            "fail_closed": policy.fail_closed,
        },
        "dnc_seeded": {
            "masked_phone": dnc_entry.masked_phone,
            "phone_hash_prefix": dnc_entry.phone_hash[:16],
            "reason": dnc_entry.reason,
            "source": dnc_entry.source,
        },
        "scenarios": {
            "nyc_allowed": nyc_payload,
            "sf_quiet_hours": sf_payload,
            "chicago_dnc": dnc_payload,
            "austin_retries": austin_retries,
            "invalid_number": invalid_payload,
        },
        "decisions": decisions,
        "scrub": scrub_payload,
        "audit_summary": {
            "total_records": len(audit_records),
            "allowed_count": allowed_count,
            "blocked_count": blocked_count,
            "records": [record.model_dump(mode="json") for record in audit_records],
        },
    }


def run_demo_simulation(db_path: str | Path | None = None) -> dict[str, Any]:
    """Run all outbound voice-agent compliance scenarios and return a JSON-safe summary.

    When ``db_path`` is omitted, a temporary directory is used and cleaned up automatically
    so no stray ``.db`` files are left in the workspace root.
    """
    if db_path is not None:
        return _execute_simulation(Path(db_path))

    with tempfile.TemporaryDirectory(prefix="callgate_demo_") as tmp_dir:
        return _execute_simulation(Path(tmp_dir) / "voice_agent_demo.db")


def create_demo_app(db_path: str | Path | None = None) -> FastAPI:
    """Create a FastAPI demo app simulating an outbound AI voice agent across US timezones."""

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        if db_path is not None:
            target = Path(db_path)
            gate = CallGate(policy=_build_demo_policy(target), db_path=target)
            await gate.initialize()
            application.state.gate = gate
            yield
        else:
            with tempfile.TemporaryDirectory(prefix="callgate_demo_app_") as tmp_dir:
                target = Path(tmp_dir) / "demo_app.db"
                gate = CallGate(policy=_build_demo_policy(target), db_path=target)
                await gate.initialize()
                application.state.gate = gate
                yield

    demo_app = FastAPI(
        title="CallGate AI Voice-Agent Compliance Demo",
        version=__version__,
        description=(
            "Interactive demo endpoints showing deterministic TCPA, DNC, frequency-cap, "
            "and PII scrubbing behavior for outbound AI voice agents."
        ),
        lifespan=lifespan,
    )
    register_sanitized_error_handlers(demo_app)

    @demo_app.get("/health")
    async def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "callgate-voice-agent-demo",
            "version": __version__,
        }

    @demo_app.post("/demo/run")
    async def run_simulation_endpoint() -> dict[str, Any]:
        return run_demo_simulation()

    @demo_app.post("/demo/call", response_model=GateDecision)
    async def simulate_call(request: GateRequest) -> GateDecision:
        active_gate: CallGate | None = getattr(demo_app.state, "gate", None)
        if active_gate is not None:
            return await active_gate.check_request(request)

        if db_path is not None:
            target = Path(db_path)
            gate = CallGate(policy=_build_demo_policy(target), db_path=target)
            await gate.initialize()
            return await gate.check_request(request)

        with tempfile.TemporaryDirectory(prefix="callgate_demo_call_") as tmp_dir:
            target = Path(tmp_dir) / "demo_call.db"
            gate = CallGate(policy=_build_demo_policy(target), db_path=target)
            await gate.initialize()
            return await gate.check_request(request)

    @demo_app.post("/demo/dnc", response_model=DncEntry)
    async def simulate_dnc_opt_out(request: DncAddRequest) -> DncEntry:
        active_gate: CallGate | None = getattr(demo_app.state, "gate", None)
        try:
            if active_gate is not None:
                return await active_gate.add_dnc(
                    request.phone_number,
                    reason=request.reason,
                    source=request.source,
                )
            if db_path is not None:
                target = Path(db_path)
                gate = CallGate(policy=_build_demo_policy(target), db_path=target)
                await gate.initialize()
                return await gate.add_dnc(
                    request.phone_number,
                    reason=request.reason,
                    source=request.source,
                )
            with tempfile.TemporaryDirectory(prefix="callgate_demo_dnc_") as tmp_dir:
                target = Path(tmp_dir) / "demo_dnc.db"
                gate = CallGate(policy=_build_demo_policy(target), db_path=target)
                await gate.initialize()
                return await gate.add_dnc(
                    request.phone_number,
                    reason=request.reason,
                    source=request.source,
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail="Invalid phone number; could not normalize to E.164.",
            ) from exc

    @demo_app.post("/demo/scrub", response_model=ScrubResult)
    async def simulate_scrub(request: ScrubRequest) -> ScrubResult:
        active_gate: CallGate | None = getattr(demo_app.state, "gate", None)
        if active_gate is not None:
            return await active_gate.scrub(request.text)
        gate = CallGate(policy=_build_demo_policy(":memory:"), db_path=":memory:")
        return await gate.scrub(request.text)

    return demo_app


def _get_console() -> Console:
    """Build a Windows-safe Rich Console that avoids mid-token wrapping in pipes."""
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    width = None if is_tty else 160
    return Console(width=width, safe_box=True, highlight=False)


def render_demo_report(summary: dict[str, Any], console: Console | None = None) -> None:
    """Render Rich tables and panels for a completed ``run_demo_simulation`` summary."""
    out = console if console is not None else _get_console()
    policy = summary["policy"]
    audit = summary["audit_summary"]
    scrub = summary["scrub"]
    dnc_seeded = summary["dnc_seeded"]

    header_grid = Table.grid(padding=(0, 2))
    header_grid.add_column(style="bold cyan", no_wrap=True)
    header_grid.add_column()
    header_grid.add_row("Reference Time (UTC):", summary["reference_time_utc"])
    header_grid.add_row("Agent ID:", summary["agent_id"])
    header_grid.add_row(
        "Allowed Window:",
        f"{policy['quiet_hours_start']} - {policy['quiet_hours_end']} (recipient local time)",
    )
    header_grid.add_row(
        "Frequency Cap:",
        f"max {policy['max_attempts']} attempts / {policy['window_hours']}h",
    )
    header_grid.add_row(
        "Pre-Seeded DNC:",
        f"{dnc_seeded['masked_phone']} (sha256:{dnc_seeded['phone_hash_prefix']}...)",
    )
    header_grid.add_row(
        "Outcome Totals:",
        f"{audit['allowed_count']} ALLOWED / {audit['blocked_count']} BLOCKED "
        f"({audit['total_records']} audit records)",
    )
    out.print(
        Panel(
            header_grid,
            title="[bold cyan]CallGate AI - Outbound Voice-Agent Compliance Demo[/bold cyan]",
            border_style="cyan",
            expand=False,
        )
    )

    decisions_table = Table(title="Simulated Outbound Call Decisions", safe_box=True)
    decisions_table.add_column("Scenario", style="bold", no_wrap=True)
    decisions_table.add_column("Masked Phone", no_wrap=True)
    decisions_table.add_column("Timezone", no_wrap=True)
    decisions_table.add_column("Local Time", no_wrap=True)
    decisions_table.add_column("Status", no_wrap=True)
    decisions_table.add_column("Rule Triggered", no_wrap=True)
    decisions_table.add_column("Att", justify="right", no_wrap=True)
    decisions_table.add_column("ID", justify="right", no_wrap=True)

    for item in summary["decisions"]:
        is_allowed = item["status"] == DecisionStatus.ALLOWED
        status_cell = (
            "[bold green]ALLOWED[/bold green]" if is_allowed else "[bold red]BLOCKED[/bold red]"
        )
        decisions_table.add_row(
            item["label"],
            item["masked_phone"],
            item["recipient_timezone"] or "-",
            item["recipient_local_time"] or "-",
            status_cell,
            item["rule_triggered"],
            str(item["attempts_in_window"]),
            str(item["audit_id"]) if item["audit_id"] is not None else "-",
        )
    out.print(decisions_table)

    pii_types = ", ".join(scrub["pii_types_found"]) if scrub["pii_types_found"] else "NONE"
    scrub_grid = Table.grid(padding=(0, 2))
    scrub_grid.add_column(style="bold cyan", no_wrap=True)
    scrub_grid.add_column()
    scrub_grid.add_row("Scrubbed Transcript:", scrub["scrubbed_text"])
    scrub_grid.add_row("Redaction Count:", str(scrub["redaction_count"]))
    scrub_grid.add_row("PII Types Found:", pii_types)
    spans = ", ".join(f"{f['pii_type']}@{f['start']}:{f['end']}" for f in scrub["findings"])
    scrub_grid.add_row("Finding Spans:", spans or "-")
    out.print(
        Panel(
            scrub_grid,
            title="[bold green]Post-Call PII Scrubber (Safe for CRM/LLM Storage)[/bold green]",
            border_style="green",
            expand=False,
        )
    )

    audit_table = Table(
        title=f"Append-Only Compliance Audit Log ({audit['total_records']} records, newest first)",
        safe_box=True,
    )
    audit_table.add_column("ID", justify="right", style="cyan", no_wrap=True)
    audit_table.add_column("Timestamp UTC", no_wrap=True)
    audit_table.add_column("Status", no_wrap=True)
    audit_table.add_column("Masked Phone", no_wrap=True)
    audit_table.add_column("Channel", no_wrap=True)
    audit_table.add_column("Rule", no_wrap=True)
    audit_table.add_column("Local Time", no_wrap=True)

    for rec in audit["records"]:
        status_cell = (
            "[green]ALLOWED[/green]"
            if rec["status"] == DecisionStatus.ALLOWED
            else "[red]BLOCKED[/red]"
        )
        audit_table.add_row(
            str(rec["id"]),
            rec["timestamp_utc"],
            status_cell,
            rec["masked_phone"],
            rec["channel"],
            rec["rule_triggered"],
            rec["recipient_local_time"] or "-",
        )
    out.print(audit_table)


def main(argv: list[str] | None = None) -> None:
    """Execute the deterministic demo using a temporary database and render output."""
    parser = argparse.ArgumentParser(
        description="Run the CallGate AI deterministic outbound voice-agent compliance demo."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit the simulation summary as JSON instead of Rich tables.",
    )
    args = parser.parse_args(argv)

    summary = run_demo_simulation()
    if args.json_output:
        print(json.dumps(summary, indent=2))
    else:
        render_demo_report(summary)


if __name__ == "__main__":
    main()
