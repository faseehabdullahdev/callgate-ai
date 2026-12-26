"""Typer CLI & Rich operator UX for CallGate AI."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from fastapi import FastAPI
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from callgate.config import PolicyConfig, ScrubberConfig, load_policy
from callgate.models import Channel, DecisionStatus
from callgate.rules import normalize_phone
from callgate.scrubber import PIIScrubber
from callgate.sdk import CallGate
from callgate.server import create_app
from callgate.store import ComplianceStore

DEFAULT_CONFIG_PATH = Path("callgate.yaml")
DEFAULT_DB_PATH = Path("callgate.db")

app = typer.Typer(
    name="callgate",
    help="Deterministic TCPA, DNC & PII Compliance Middleware for AI Voice & SMS Agents.",
    no_args_is_help=True,
)


def _get_console(*, stderr: bool = False) -> Console:
    """Build a Windows-safe Rich Console that avoids mid-token wrapping in non-TTY pipes."""
    stream = sys.stderr if stderr else sys.stdout
    is_tty = hasattr(stream, "isatty") and stream.isatty()
    width = None if is_tty else 140
    return Console(stderr=stderr, width=width, safe_box=True, highlight=False)


def _print_error(message: str) -> None:
    """Render a sanitized error panel without echoing sensitive user inputs."""
    console = _get_console(stderr=False)
    console.print(
        Panel(
            f"[bold red]Error:[/bold red] {escape(message)}",
            title="CallGate Error",
            border_style="red",
            expand=False,
        )
    )


def _format_policy_error(exc: Exception) -> str:
    """Format policy load/validation failures without leaking raw YAML input values."""
    if isinstance(exc, ValidationError):
        details = [
            f"{'.'.join(str(part) for part in err.get('loc', ())) or 'policy'}"
            f" ({err.get('type', 'validation_error')})"
            for err in exc.errors()
        ]
        return f"invalid fields: {', '.join(details)}"
    return str(exc)


def _is_explicit_param(ctx: typer.Context, param_name: str) -> bool:
    """Return True when the user explicitly supplied ``param_name`` on the command line."""
    source = ctx.get_parameter_source(param_name)
    return source is not None and getattr(source, "name", "") != "DEFAULT"


def _resolve_config_path(ctx: typer.Context, config: Path) -> tuple[Path, bool]:
    """Resolve effective policy path and whether it was explicitly specified via CLI or env."""
    if _is_explicit_param(ctx, "config"):
        return config, True
    env_config = os.environ.get("CALLGATE_CONFIG", "").strip()
    if env_config:
        return Path(env_config), True
    return config, False


def _resolve_db_override(ctx: typer.Context, db: Path | None) -> Path | None:
    """Resolve optional SQLite path override from ``--db`` or ``CALLGATE_DB``."""
    if _is_explicit_param(ctx, "db") and db is not None:
        return db
    if db is not None:
        return db
    env_db = os.environ.get("CALLGATE_DB", "").strip()
    return Path(env_db) if env_db else None


def _resolve_policy(ctx: typer.Context, config: Path) -> PolicyConfig:
    """Load policy from ``config``, falling back to defaults only if default path is absent."""
    target_config, explicit = _resolve_config_path(ctx, config)
    if not target_config.exists():
        if explicit:
            _print_error(f"Policy configuration file not found: {target_config}")
            raise typer.Exit(code=1)
        return PolicyConfig()

    try:
        return load_policy(target_config)
    except (FileNotFoundError, ValueError, ValidationError, OSError) as exc:
        _print_error(f"Invalid policy configuration ({target_config}): {_format_policy_error(exc)}")
        raise typer.Exit(code=1) from None


def _parse_reference_time(raw_iso: str | None) -> datetime | None:
    """Parse an optional ISO-8601 UTC timestamp string."""
    if raw_iso is None:
        return None
    cleaned = raw_iso.strip()
    if not cleaned:
        _print_error("Option '--at' must be a valid ISO-8601 timestamp.")
        raise typer.Exit(code=1)
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        _print_error("Invalid ISO-8601 timestamp for '--at' (expected e.g. 2026-01-15T13:30:00Z).")
        raise typer.Exit(code=1) from None


@app.command("validate")
def validate_cmd(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to CallGate YAML policy file."),
    ] = DEFAULT_CONFIG_PATH,
) -> None:
    """Load and validate a CallGate YAML policy file and display its summary."""
    try:
        policy = load_policy(config)
    except (FileNotFoundError, ValueError, ValidationError, OSError) as exc:
        _print_error(f"Policy validation failed for '{config}': {_format_policy_error(exc)}")
        raise typer.Exit(code=1) from None

    qh = policy.quiet_hours
    cap = policy.frequency_cap
    scrub = policy.scrubbers

    start_label = qh.start_time.strftime("%H:%M:%S" if qh.start_time.second else "%H:%M")
    end_label = qh.end_time.strftime("%H:%M:%S" if qh.end_time.second else "%H:%M")
    qh_window = f"{start_label} - {end_label}"
    enabled_scrubbers = [
        name
        for name, active in (
            ("SSN", scrub.ssn),
            ("CREDIT_CARD", scrub.credit_card),
            ("ROUTING_NUMBER", scrub.routing_number),
        )
        if active
    ]
    scrubber_label = ", ".join(enabled_scrubbers) if enabled_scrubbers else "NONE"

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    grid.add_row("Config File:", str(config))
    grid.add_row("Policy Version:", policy.version)
    grid.add_row("Database Path:", policy.database_path)
    grid.add_row(
        "Quiet Hours:",
        f"{'ENABLED' if qh.enabled else 'DISABLED'} (Allowed Window: {qh_window})",
    )
    grid.add_row("Default Region:", qh.default_region)
    grid.add_row("Fallback Timezone:", qh.fallback_timezone or "None (strict fail-closed)")
    grid.add_row(
        "Frequency Cap:",
        (
            f"{'ENABLED' if cap.enabled else 'DISABLED'} "
            f"(max {cap.max_attempts} attempts / {cap.window_hours}h)"
        ),
    )
    grid.add_row("PII Scrubbers:", scrubber_label)
    grid.add_row("Fail-Closed:", "ENABLED" if policy.fail_closed else "DISABLED")

    console = _get_console()
    console.print(
        Panel(
            grid,
            title="[bold green]Policy Valid[/bold green]",
            border_style="green",
            expand=False,
        )
    )


@app.command("check")
def check_cmd(
    ctx: typer.Context,
    phone: Annotated[
        str,
        typer.Argument(metavar="PHONE", help="Recipient phone number to evaluate."),
    ],
    channel: Annotated[
        Channel,
        typer.Option("--channel", help="Outbound communication channel (voice or sms)."),
    ] = Channel.VOICE,
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to CallGate YAML policy file."),
    ] = DEFAULT_CONFIG_PATH,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Override SQLite compliance database path."),
    ] = None,
    at: Annotated[
        str | None,
        typer.Option("--at", help="Reference UTC timestamp in ISO-8601 format."),
    ] = None,
    agent_id: Annotated[
        str | None,
        typer.Option("--agent-id", help="Optional calling AI agent identifier."),
    ] = None,
    no_record: Annotated[
        bool,
        typer.Option("--no-record", help="Evaluate compliance without recording an attempt."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output decision as machine-readable JSON."),
    ] = False,
    fail_on_block: Annotated[
        bool,
        typer.Option("--fail-on-block", help="Exit with code 2 if the decision is BLOCKED."),
    ] = False,
) -> None:
    """Evaluate deterministic TCPA, DNC, quiet-hours, and frequency-cap compliance."""
    policy = _resolve_policy(ctx, config)
    reference_dt = _parse_reference_time(at)
    resolved_db = _resolve_db_override(ctx, db)

    gate = CallGate(policy=policy, db_path=resolved_db)
    gate.store.initialize_sync()
    decision = gate.check_sync(
        phone,
        channel=channel,
        agent_id=agent_id,
        reference_time_utc=reference_dt,
        record_attempt=not no_record,
    )

    if json_output:
        typer.echo(json.dumps(decision.model_dump(mode="json"), indent=2))
    else:
        is_allowed = decision.status == DecisionStatus.ALLOWED
        badge = "[bold green]ALLOWED[/bold green]" if is_allowed else "[bold red]BLOCKED[/bold red]"
        border = "green" if is_allowed else "red"

        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column()
        grid.add_row("Status:", badge)
        grid.add_row("Masked Phone:", decision.masked_phone)
        grid.add_row("Channel:", str(decision.channel))
        grid.add_row("Rule Triggered:", escape(str(decision.rule_triggered)))
        grid.add_row("Reason:", escape(decision.reason))
        grid.add_row("Timezone:", decision.recipient_timezone or "-")
        grid.add_row("Local Time:", decision.recipient_local_time or "-")
        grid.add_row("Attempts in Window:", str(decision.attempts_in_window))
        grid.add_row("Audit ID:", str(decision.audit_id) if decision.audit_id is not None else "-")
        grid.add_row("Evaluated At (UTC):", decision.evaluated_at_utc.isoformat())

        console = _get_console()
        console.print(
            Panel(
                grid,
                title="CallGate Compliance Decision",
                border_style=border,
                expand=False,
            )
        )

    if fail_on_block and decision.status == DecisionStatus.BLOCKED:
        raise typer.Exit(code=2)


@app.command("dnc-add")
def dnc_add_cmd(
    ctx: typer.Context,
    phone: Annotated[
        str,
        typer.Argument(metavar="PHONE", help="Phone number to register on the Do-Not-Call list."),
    ],
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to CallGate YAML policy file."),
    ] = DEFAULT_CONFIG_PATH,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Override SQLite compliance database path."),
    ] = None,
    reason: Annotated[
        str,
        typer.Option("--reason", help="Audit reason for DNC registration."),
    ] = "user_opt_out",
    source: Annotated[
        str,
        typer.Option("--source", help="Originating source of the DNC request."),
    ] = "cli",
) -> None:
    """Normalize, SHA-256 hash, mask, and add a phone number to the DNC registry."""
    policy = _resolve_policy(ctx, config)
    if normalize_phone(phone, default_region=policy.quiet_hours.default_region) is None:
        _print_error("Invalid phone number; failed E.164 normalization. Cannot add to DNC.")
        raise typer.Exit(code=1)

    resolved_db = _resolve_db_override(ctx, db)
    gate = CallGate(policy=policy, db_path=resolved_db)
    gate.store.initialize_sync()

    try:
        entry = gate.add_dnc_sync(phone, reason=reason, source=source)
    except ValueError:
        _print_error("Invalid phone number; failed E.164 normalization. Cannot add to DNC.")
        raise typer.Exit(code=1) from None

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    grid.add_row("Masked Phone:", entry.masked_phone)
    grid.add_row("SHA-256 Prefix:", f"{entry.phone_hash[:16]}...")
    grid.add_row("Reason:", escape(entry.reason))
    grid.add_row("Source:", escape(entry.source))
    grid.add_row("Recorded At (UTC):", entry.created_at_utc)

    console = _get_console()
    console.print(
        Panel(
            grid,
            title="[bold green]DNC Entry Registered[/bold green]",
            border_style="green",
            expand=False,
        )
    )


@app.command("scrub")
def scrub_cmd(
    ctx: typer.Context,
    text: Annotated[
        str,
        typer.Argument(metavar="TEXT", help="Transcript or prompt text to scrub for PII."),
    ],
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to CallGate YAML policy file."),
    ] = DEFAULT_CONFIG_PATH,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output scrub findings as machine-readable JSON."),
    ] = False,
) -> None:
    """Deterministically redact SSNs, credit cards, and ABA routing numbers from text."""
    target_config, explicit_config = _resolve_config_path(ctx, config)
    if target_config.exists() or explicit_config:
        policy = _resolve_policy(ctx, config)
        scrubber_cfg = policy.scrubbers
    else:
        scrubber_cfg = ScrubberConfig()

    result = PIIScrubber(scrubber_cfg).scrub(text)

    if json_output:
        typer.echo(json.dumps(result.model_dump(mode="json"), indent=2))
        return

    pii_summary = ", ".join(result.pii_types_found) if result.pii_types_found else "NONE"
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", no_wrap=True)
    grid.add_column()
    grid.add_row("Scrubbed Text:", escape(result.scrubbed_text))
    grid.add_row("Redaction Count:", str(result.redaction_count))
    grid.add_row("Detected PII Types:", pii_summary)

    console = _get_console()
    console.print(
        Panel(
            grid,
            title="CallGate PII Scrubber",
            border_style="cyan",
            expand=False,
        )
    )


@app.command("audit")
def audit_cmd(
    ctx: typer.Context,
    db: Annotated[
        Path,
        typer.Option("--db", help="Path to SQLite compliance database."),
    ] = DEFAULT_DB_PATH,
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to CallGate YAML policy file."),
    ] = DEFAULT_CONFIG_PATH,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, max=1000, help="Maximum recent audit records to display."),
    ] = 25,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Output audit rows as machine-readable JSON."),
    ] = False,
) -> None:
    """Display recent immutable compliance audit log entries."""
    policy = _resolve_policy(ctx, config)
    if _is_explicit_param(ctx, "db"):
        resolved_db = db
    elif env_db := os.environ.get("CALLGATE_DB", "").strip():
        resolved_db = Path(env_db)
    else:
        resolved_db = Path(policy.database_path)

    if str(resolved_db) != ":memory:" and not resolved_db.exists():
        records = []
    else:
        store = ComplianceStore(resolved_db)
        store.initialize_sync()
        records = store.list_audit_logs_sync(limit=limit)

    if json_output:
        typer.echo(json.dumps([record.model_dump(mode="json") for record in records], indent=2))
        return

    console = _get_console()
    if not records:
        console.print(
            Panel(
                "No compliance audit records found. Run 'callgate check' to record evaluations.",
                title="CallGate Audit Log",
                border_style="yellow",
                expand=False,
            )
        )
        return

    table = Table(title=f"CallGate Compliance Audit Log (latest {len(records)})", safe_box=True)
    table.add_column("ID", justify="right", style="cyan", no_wrap=True)
    table.add_column("Timestamp UTC", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Masked Phone", no_wrap=True)
    table.add_column("Channel", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Local Time", no_wrap=True)
    table.add_column("Timezone", no_wrap=True)

    for rec in records:
        status_cell = (
            "[green]ALLOWED[/green]"
            if rec.status == DecisionStatus.ALLOWED
            else "[red]BLOCKED[/red]"
        )
        table.add_row(
            str(rec.id),
            rec.timestamp_utc,
            status_cell,
            escape(rec.masked_phone),
            escape(rec.channel),
            escape(rec.rule_triggered),
            escape(rec.recipient_local_time or "-"),
            escape(rec.recipient_timezone or "-"),
        )

    console.print(table)


@app.command("serve")
def serve_cmd(
    ctx: typer.Context,
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to CallGate YAML policy file."),
    ] = DEFAULT_CONFIG_PATH,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Override SQLite compliance database path."),
    ] = None,
    host: Annotated[
        str,
        typer.Option("--host", help="Bind host interface for the FastAPI sidecar."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", min=1, max=65535, help="Bind TCP port for the FastAPI sidecar."),
    ] = 8082,
) -> None:
    """Start the CallGate AI FastAPI compliance sidecar HTTP server."""
    target_config, explicit_config = _resolve_config_path(ctx, config)
    config_arg: Path | None
    if explicit_config or target_config.exists():
        _resolve_policy(ctx, config)
        config_arg = target_config
    else:
        config_arg = None

    resolved_db = _resolve_db_override(ctx, db)
    fastapi_app: FastAPI = create_app(config_path=config_arg, db_path=resolved_db)

    console = _get_console()
    console.print(
        Panel(
            f"Starting CallGate AI sidecar on [bold]http://{host}:{port}[/bold]",
            title="CallGate Server",
            border_style="cyan",
            expand=False,
        )
    )
    uvicorn.run(fastapi_app, host=host, port=port)


if __name__ == "__main__":
    app()
