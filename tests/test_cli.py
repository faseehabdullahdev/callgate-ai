"""CLI tests for CallGate AI Typer commands and Rich operator UX."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from fastapi import FastAPI
from typer.testing import CliRunner

from callgate.cli import app
from callgate.store import ComplianceStore

runner = CliRunner()


def _write_valid_policy(tmp_path: Path, db_path: Path) -> Path:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        f"""
version: "1.0"
database_path: "{db_path.as_posix()}"
fail_closed: true
quiet_hours:
  enabled: true
  start_time: "08:00"
  end_time: "21:00"
  default_region: "US"
  fallback_timezone: null
frequency_cap:
  enabled: true
  max_attempts: 3
  window_hours: 24
scrubbers:
  ssn: true
  credit_card: true
  routing_number: true
""".strip(),
        encoding="utf-8",
    )
    return policy_file


def test_validate_valid_policy(tmp_path: Path) -> None:
    db_path = tmp_path / "validate.db"
    policy_file = _write_valid_policy(tmp_path, db_path)

    result = runner.invoke(app, ["validate", "--config", str(policy_file)])

    assert result.exit_code == 0
    assert "Policy Valid" in result.stdout
    assert "08:00 - 21:00" in result.stdout
    assert "US" in result.stdout
    assert "max 3 attempts / 24h" in result.stdout
    assert "SSN, CREDIT_CARD, ROUTING_NUMBER" in result.stdout


def test_validate_invalid_and_missing_policy_exits_1(tmp_path: Path) -> None:
    missing_path = tmp_path / "missing.yaml"
    missing_res = runner.invoke(app, ["validate", "--config", str(missing_path)])
    assert missing_res.exit_code == 1
    assert "Policy validation failed" in missing_res.stdout

    invalid_file = tmp_path / "invalid.yaml"
    invalid_file.write_text(
        """
quiet_hours:
  start_time: "09:00"
  end_time: "09:00"
""".strip(),
        encoding="utf-8",
    )
    invalid_res = runner.invoke(app, ["validate", "--config", str(invalid_file)])
    assert invalid_res.exit_code == 1
    assert "Policy validation failed" in invalid_res.stdout


def test_check_allowed_blocked_json_and_fail_on_block(tmp_path: Path) -> None:
    db_path = tmp_path / "check.db"
    policy_file = _write_valid_policy(tmp_path, db_path)

    raw_nyc = "+12125550143"
    raw_sf = "+14155552671"

    # 1) ALLOWED: 13:30 UTC -> 08:30 EST in New York
    allowed_res = runner.invoke(
        app,
        [
            "check",
            raw_nyc,
            "--channel",
            "voice",
            "--config",
            str(policy_file),
            "--db",
            str(db_path),
            "--at",
            "2026-01-15T13:30:00Z",
            "--agent-id",
            "cli-agent-1",
            "--fail-on-block",
        ],
    )
    assert allowed_res.exit_code == 0
    assert "ALLOWED" in allowed_res.stdout
    assert "+1212***0143" in allowed_res.stdout
    assert raw_nyc not in allowed_res.stdout

    # 2) BLOCKED (quiet hours): 13:30 UTC -> 05:30 PST in San Francisco (default exit 0)
    blocked_res = runner.invoke(
        app,
        [
            "check",
            raw_sf,
            "--channel",
            "voice",
            "--config",
            str(policy_file),
            "--db",
            str(db_path),
            "--at",
            "2026-01-15T13:30:00Z",
        ],
    )
    assert blocked_res.exit_code == 0
    assert "BLOCKED" in blocked_res.stdout
    assert "QUIET_HOURS" in blocked_res.stdout
    assert "+1415***2671" in blocked_res.stdout
    assert raw_sf not in blocked_res.stdout

    # 3) --json + --fail-on-block exits 2 when BLOCKED
    blocked_json_res = runner.invoke(
        app,
        [
            "check",
            raw_sf,
            "--channel",
            "sms",
            "--config",
            str(policy_file),
            "--db",
            str(db_path),
            "--at",
            "2026-01-15T13:30:00Z",
            "--no-record",
            "--json",
            "--fail-on-block",
        ],
    )
    assert blocked_json_res.exit_code == 2
    assert raw_sf not in blocked_json_res.stdout
    payload = json.loads(blocked_json_res.stdout)
    assert payload["allowed"] is False
    assert payload["status"] == "BLOCKED"
    assert payload["channel"] == "sms"
    assert payload["rule_triggered"] == "QUIET_HOURS"
    assert payload["masked_phone"] == "+1415***2671"
    assert payload["recipient_timezone"] == "America/Los_Angeles"


def test_dnc_add_valid_and_invalid_without_pii_leakage(tmp_path: Path) -> None:
    db_path = tmp_path / "dnc.db"
    policy_file = _write_valid_policy(tmp_path, db_path)
    raw_phone = "+14155552671"

    valid_res = runner.invoke(
        app,
        [
            "dnc-add",
            "(415) 555-2671",
            "--config",
            str(policy_file),
            "--db",
            str(db_path),
            "--reason",
            "user_opt_out",
            "--source",
            "cli",
        ],
    )
    assert valid_res.exit_code == 0
    assert "DNC Entry Registered" in valid_res.stdout
    assert "+1415***2671" in valid_res.stdout
    assert raw_phone not in valid_res.stdout
    assert "(415) 555-2671" not in valid_res.stdout

    # Confirm subsequent daytime check hits DNC_REGISTRY
    dnc_check = runner.invoke(
        app,
        [
            "check",
            raw_phone,
            "--config",
            str(policy_file),
            "--db",
            str(db_path),
            "--at",
            "2026-01-15T19:00:00Z",
            "--json",
        ],
    )
    assert dnc_check.exit_code == 0
    assert json.loads(dnc_check.stdout)["rule_triggered"] == "DNC_REGISTRY"

    # Invalid phone must exit 1 and never echo raw input
    bad_raw = "1-800-RAW-SECRET-BAD"
    invalid_res = runner.invoke(
        app,
        [
            "dnc-add",
            bad_raw,
            "--config",
            str(policy_file),
            "--db",
            str(db_path),
        ],
    )
    assert invalid_res.exit_code == 1
    assert bad_raw not in invalid_res.stdout
    assert "Invalid phone number" in invalid_res.stdout


def test_scrub_rich_and_json_and_missing_default_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_ssn = "123-45-6789"
    raw_card = "4111 1111 1111 1111"
    sample_text = f"Customer SSN is {raw_ssn} and card is {raw_card}."

    # Run in an empty working directory where default callgate.yaml does not exist
    monkeypatch.chdir(tmp_path)

    rich_res = runner.invoke(app, ["scrub", sample_text])
    assert rich_res.exit_code == 0
    assert "[REDACTED_SSN]" in rich_res.stdout
    assert "[REDACTED_CREDIT_CARD]" in rich_res.stdout
    assert "2" in rich_res.stdout
    assert "CREDIT_CARD, SSN" in rich_res.stdout
    assert raw_ssn not in rich_res.stdout
    assert raw_card not in rich_res.stdout

    json_res = runner.invoke(app, ["scrub", sample_text, "--json"])
    assert json_res.exit_code == 0
    assert raw_ssn not in json_res.stdout
    assert raw_card not in json_res.stdout
    parsed = json.loads(json_res.stdout)
    assert parsed["scrubbed_text"] == (
        "Customer SSN is [REDACTED_SSN] and card is [REDACTED_CREDIT_CARD]."
    )
    assert parsed["redaction_count"] == 2
    assert parsed["pii_types_found"] == ["CREDIT_CARD", "SSN"]


def test_audit_empty_populated_and_json(tmp_path: Path) -> None:
    empty_db = tmp_path / "empty_audit.db"
    ComplianceStore(empty_db).initialize_sync()

    empty_res = runner.invoke(app, ["audit", "--db", str(empty_db)])
    assert empty_res.exit_code == 0
    assert "No compliance audit records found" in empty_res.stdout

    empty_json_res = runner.invoke(app, ["audit", "--db", str(empty_db), "--json"])
    assert empty_json_res.exit_code == 0
    assert json.loads(empty_json_res.stdout) == []

    # Populate DB via check commands
    populated_db = tmp_path / "populated_audit.db"
    policy_file = _write_valid_policy(tmp_path, populated_db)

    runner.invoke(
        app,
        [
            "check",
            "+12125550143",
            "--config",
            str(policy_file),
            "--db",
            str(populated_db),
            "--at",
            "2026-01-15T14:00:00Z",
        ],
    )
    runner.invoke(
        app,
        [
            "check",
            "+14155552671",
            "--config",
            str(policy_file),
            "--db",
            str(populated_db),
            "--at",
            "2026-01-15T13:30:00Z",
        ],
    )

    table_res = runner.invoke(
        app,
        ["audit", "--db", str(populated_db), "--config", str(policy_file), "--limit", "10"],
    )
    assert table_res.exit_code == 0
    assert "Timestamp UTC" in table_res.stdout
    assert "Masked Phone" in table_res.stdout
    assert "ALLOWED" in table_res.stdout
    assert "BLOCKED" in table_res.stdout
    assert "QUIET_HOURS" in table_res.stdout
    assert "+1212***0143" in table_res.stdout
    assert "+1415***2671" in table_res.stdout
    assert "+12125550143" not in table_res.stdout
    assert "+14155552671" not in table_res.stdout

    json_res = runner.invoke(
        app,
        ["audit", "--db", str(populated_db), "--limit", "10", "--json"],
    )
    assert json_res.exit_code == 0
    rows = json.loads(json_res.stdout)
    assert len(rows) == 2
    assert rows[0]["masked_phone"] == "+1415***2671"
    assert rows[0]["rule_triggered"] == "QUIET_HOURS"
    assert rows[1]["masked_phone"] == "+1212***0143"
    assert rows[1]["status"] == "ALLOWED"


def test_serve_invokes_uvicorn_with_host_and_port(tmp_path: Path) -> None:
    db_path = tmp_path / "serve.db"
    policy_file = _write_valid_policy(tmp_path, db_path)

    with patch("callgate.cli.uvicorn.run") as mock_uvicorn_run:
        result = runner.invoke(
            app,
            [
                "serve",
                "--config",
                str(policy_file),
                "--db",
                str(db_path),
                "--host",
                "0.0.0.0",
                "--port",
                "9095",
            ],
        )

    assert result.exit_code == 0
    mock_uvicorn_run.assert_called_once()
    call_args, call_kwargs = mock_uvicorn_run.call_args
    assert len(call_args) == 1
    assert isinstance(call_args[0], FastAPI)
    assert call_kwargs == {"host": "0.0.0.0", "port": 9095}


def test_cli_honors_callgate_db_and_config_env_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_default_db = tmp_path / "policy_default.db"
    env_override_db = tmp_path / "docker_volume.db"
    explicit_cli_db = tmp_path / "explicit_cli.db"
    policy_file = _write_valid_policy(tmp_path, policy_default_db)

    monkeypatch.setenv("CALLGATE_CONFIG", str(policy_file))
    monkeypatch.setenv("CALLGATE_DB", str(env_override_db))

    # 1) `serve` without --config or --db honors CALLGATE_CONFIG and CALLGATE_DB
    with patch("callgate.cli.uvicorn.run") as mock_uvicorn_run:
        serve_env_res = runner.invoke(app, ["serve", "--host", "0.0.0.0", "--port", "8082"])

    assert serve_env_res.exit_code == 0
    served_app = mock_uvicorn_run.call_args[0][0]
    assert isinstance(served_app, FastAPI)
    assert Path(served_app.state.gate.policy.database_path) == env_override_db

    # 2) Explicit --db takes precedence over CALLGATE_DB
    with patch("callgate.cli.uvicorn.run") as mock_uvicorn_run_override:
        serve_explicit_res = runner.invoke(
            app,
            ["serve", "--db", str(explicit_cli_db), "--port", "8082"],
        )

    assert serve_explicit_res.exit_code == 0
    explicit_app = mock_uvicorn_run_override.call_args[0][0]
    assert Path(explicit_app.state.gate.policy.database_path) == explicit_cli_db

    # 3) `dnc-add`, `check`, and `audit` also honor CALLGATE_DB / CALLGATE_CONFIG
    add_res = runner.invoke(app, ["dnc-add", "+14155552671"])
    assert add_res.exit_code == 0
    assert env_override_db.exists()
    assert not policy_default_db.exists()

    check_res = runner.invoke(
        app,
        ["check", "+14155552671", "--at", "2026-01-15T19:00:00Z", "--json"],
    )
    assert check_res.exit_code == 0
    assert json.loads(check_res.stdout)["rule_triggered"] == "DNC_REGISTRY"

    audit_res = runner.invoke(app, ["audit", "--json"])
    assert audit_res.exit_code == 0
    audit_rows = json.loads(audit_res.stdout)
    assert len(audit_rows) == 1
    assert audit_rows[0]["rule_triggered"] == "DNC_REGISTRY"


def test_svg_assets_and_deployment_manifests_valid() -> None:
    repo_root = Path(__file__).resolve().parent.parent

    logo_path = repo_root / "docs" / "assets" / "logo.svg"
    hero_path = repo_root / "docs" / "assets" / "hero-preview.svg"
    assert logo_path.is_file()
    assert hero_path.is_file()

    logo_root = ET.fromstring(logo_path.read_text(encoding="utf-8"))
    assert logo_root.tag.endswith("svg")
    assert logo_root.attrib.get("viewBox") == "0 0 120 120"

    hero_text = hero_path.read_text(encoding="utf-8")
    hero_root = ET.fromstring(hero_text)
    assert hero_root.tag.endswith("svg")
    assert hero_root.attrib.get("viewBox") == "0 0 960 420"
    for expected_token in (
        "/v1/check",
        "BLOCKED",
        "QUIET_HOURS",
        "+1415***2671",
        "America/Los_Angeles (06:14 PST)",
        "/v1/scrub",
        "[REDACTED_SSN]",
        "[REDACTED_CREDIT_CARD]",
        "[REDACTED_ROUTING_NUMBER]",
    ):
        assert expected_token in hero_text

    compose_data = yaml.safe_load((repo_root / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "callgate" in compose_data["services"]
    assert "callgate_data" in compose_data["volumes"]

    ci_data = yaml.safe_load(
        (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    assert ci_data["name"] == "CI"
    assert "lint-and-test" in ci_data["jobs"]
