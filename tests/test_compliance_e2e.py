"""End-to-end compliance tests covering demo, FastAPI sidecar, CLI, and SQLite invariants."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from callgate.cli import app as cli_app
from callgate.config import FrequencyCapConfig, PolicyConfig
from callgate.server import create_app

runner = CliRunner()

_DEMO_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "demo" / "mock_voice_agent.py"

RAW_PHONES = (
    "+12125550199",
    "12125550199",
    "2125550199",
    "+14155552671",
    "14155552671",
    "4155552671",
    "+13125550144",
    "13125550144",
    "3125550144",
    "+17375550188",
    "17375550188",
    "7375550188",
    "555-CALL-NOW",
)

RAW_PII_SECRETS = (
    "123-45-6789",
    "123456789",
    "4111-1111-1111-1111",
    "4111 1111 1111 1111",
    "4111111111111111",
    "021000021",
)

COMPLIANCE_TABLES = ("dnc_registry", "contact_attempts", "compliance_audit_log")


def _load_demo_module() -> ModuleType:
    """Import ``demo/mock_voice_agent.py`` directly without relying on ``cwd`` in ``sys.path``."""
    spec = importlib.util.spec_from_file_location("mock_voice_agent", _DEMO_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write_policy_yaml(tmp_path: Path, db_path: Path, max_attempts: int = 3) -> Path:
    policy_path = tmp_path / "callgate_e2e.yaml"
    policy_path.write_text(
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
  max_attempts: {max_attempts}
  window_hours: 24
scrubbers:
  ssn: true
  credit_card: true
  routing_number: true
""".strip(),
        encoding="utf-8",
    )
    return policy_path


def _assert_zero_raw_pii_in_db(
    db_path: Path,
    forbidden_values: tuple[str, ...],
    *,
    require_populated_tables: bool = True,
) -> None:
    """Scan every column of every row in CallGate tables and assert zero raw PII."""
    conn = sqlite3.connect(db_path)
    try:
        for table in COMPLIANCE_TABLES:
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            if require_populated_tables:
                assert len(rows) > 0, f"Expected non-empty compliance table {table}"
            for row in rows:
                serialized = " | ".join("" if cell is None else str(cell) for cell in row)
                for secret in forbidden_values:
                    assert secret not in serialized, (
                        f"Raw secret leaked in table {table}: found forbidden value"
                    )
    finally:
        conn.close()


def test_demo_simulation_e2e_and_no_raw_pii(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    demo_mod = _load_demo_module()

    # First verify default db_path=None leaves zero .db files in the current directory.
    clean_workdir = tmp_path / "clean_workdir"
    clean_workdir.mkdir()
    monkeypatch.chdir(clean_workdir)
    default_summary = demo_mod.run_demo_simulation()
    assert list(clean_workdir.glob("*.db*")) == []
    assert default_summary["audit_summary"]["total_records"] == 8

    # Next run with an explicit temporary db_path so we can inspect SQLite contents directly.
    db_path = tmp_path / "demo_e2e.db"
    summary = demo_mod.run_demo_simulation(db_path=db_path)

    # Summary must be cleanly JSON-serializable and contain zero raw secrets/phones.
    serialized = json.dumps(summary)
    for forbidden in RAW_PHONES + RAW_PII_SECRETS:
        assert forbidden not in serialized

    assert summary["reference_time_utc"] == "2026-01-15T14:00:00Z"
    assert summary["dnc_seeded"]["masked_phone"] == "+1312***0144"

    scenarios = summary["scenarios"]

    # 1. NYC 09:00 EST -> ALLOWED (NONE)
    nyc = scenarios["nyc_allowed"]
    assert nyc["allowed"] is True
    assert nyc["status"] == "ALLOWED"
    assert nyc["rule_triggered"] == "NONE"
    assert nyc["masked_phone"] == "+1212***0199"
    assert nyc["recipient_timezone"] == "America/New_York"
    assert nyc["recipient_local_time"] == "2026-01-15T09:00:00-05:00"

    # 2. San Francisco 06:00 PST -> BLOCKED (QUIET_HOURS)
    sf = scenarios["sf_quiet_hours"]
    assert sf["allowed"] is False
    assert sf["status"] == "BLOCKED"
    assert sf["rule_triggered"] == "QUIET_HOURS"
    assert sf["masked_phone"] == "+1415***2671"
    assert sf["recipient_timezone"] == "America/Los_Angeles"
    assert sf["recipient_local_time"] == "2026-01-15T06:00:00-08:00"

    # 3. Chicago DNC opt-out -> BLOCKED (DNC_REGISTRY)
    dnc = scenarios["chicago_dnc"]
    assert dnc["allowed"] is False
    assert dnc["status"] == "BLOCKED"
    assert dnc["rule_triggered"] == "DNC_REGISTRY"
    assert dnc["masked_phone"] == "+1312***0144"

    # 4. Austin TX 08:00 CST frequency cap (max_attempts=3)
    retries = scenarios["austin_retries"]
    assert len(retries) == 4
    for idx in range(3):
        assert retries[idx]["allowed"] is True
        assert retries[idx]["status"] == "ALLOWED"
        assert retries[idx]["rule_triggered"] == "NONE"
        assert retries[idx]["attempts_in_window"] == idx + 1
        assert retries[idx]["recipient_timezone"] == "America/Chicago"
        assert retries[idx]["recipient_local_time"] == "2026-01-15T08:00:00-06:00"
    assert retries[3]["allowed"] is False
    assert retries[3]["status"] == "BLOCKED"
    assert retries[3]["rule_triggered"] == "FREQUENCY_CAP"
    assert retries[3]["attempts_in_window"] == 3

    # 5. Invalid number -> BLOCKED (INVALID_NUMBER, fail closed)
    invalid = scenarios["invalid_number"]
    assert invalid["allowed"] is False
    assert invalid["status"] == "BLOCKED"
    assert invalid["rule_triggered"] == "INVALID_NUMBER"
    assert invalid["masked_phone"] == "<invalid>"

    # 6. Post-call transcript scrubbing
    scrub = summary["scrub"]
    assert scrub["redaction_count"] == 3
    assert scrub["pii_types_found"] == ["CREDIT_CARD", "ROUTING_NUMBER", "SSN"]
    assert "[REDACTED_SSN]" in scrub["scrubbed_text"]
    assert "[REDACTED_CREDIT_CARD]" in scrub["scrubbed_text"]
    assert "[REDACTED_ROUTING_NUMBER]" in scrub["scrubbed_text"]
    for raw_secret in RAW_PII_SECRETS:
        assert raw_secret not in scrub["scrubbed_text"]

    # Audit summary totals
    audit = summary["audit_summary"]
    assert audit["total_records"] == 8
    assert audit["allowed_count"] == 4
    assert audit["blocked_count"] == 4

    # Database must contain zero raw phone numbers or PII secrets across all 3 tables.
    _assert_zero_raw_pii_in_db(db_path, RAW_PHONES + RAW_PII_SECRETS)


def test_demo_script_cli_leaves_no_stray_db_files(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, str(_DEMO_SCRIPT_PATH)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ALLOWED" in proc.stdout
    assert "QUIET_HOURS" in proc.stdout
    assert "DNC_REGISTRY" in proc.stdout
    assert "FREQUENCY_CAP" in proc.stdout
    assert "INVALID_NUMBER" in proc.stdout
    assert "[REDACTED_SSN]" in proc.stdout
    assert "[REDACTED_CREDIT_CARD]" in proc.stdout
    assert "[REDACTED_ROUTING_NUMBER]" in proc.stdout
    for forbidden in RAW_PHONES + RAW_PII_SECRETS:
        assert forbidden not in proc.stdout
    assert list(tmp_path.glob("*.db*")) == []

    json_proc = subprocess.run(
        [sys.executable, str(_DEMO_SCRIPT_PATH), "--json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_proc.returncode == 0, json_proc.stderr
    parsed = json.loads(json_proc.stdout)
    assert parsed["scrub"]["redaction_count"] == 3
    assert list(tmp_path.glob("*.db*")) == []


def test_demo_fastapi_app_factory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    demo_mod = _load_demo_module()

    # Default create_demo_app() manages its own temporary DB during lifespan without stray files.
    demo_app = demo_mod.create_demo_app()
    with TestClient(demo_app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        dnc_res = client.post(
            "/demo/dnc",
            json={"phone_number": "+13125550144", "reason": "opt_out", "source": "demo_api"},
        )
        assert dnc_res.status_code == 200
        assert dnc_res.json()["masked_phone"] == "+1312***0144"

        blocked_dnc = client.post(
            "/demo/call",
            json={
                "phone_number": "+13125550144",
                "channel": "voice",
                "reference_time_utc": "2026-01-15T14:00:00Z",
            },
        )
        assert blocked_dnc.status_code == 200
        assert blocked_dnc.json()["rule_triggered"] == "DNC_REGISTRY"

        call_res = client.post(
            "/demo/call",
            json={
                "phone_number": "+12125550199",
                "channel": "voice",
                "reference_time_utc": "2026-01-15T14:00:00Z",
            },
        )
        assert call_res.status_code == 200
        assert call_res.json()["status"] == "ALLOWED"

        scrub_res = client.post(
            "/demo/scrub",
            json={"text": "SSN 123-45-6789 card 4111-1111-1111-1111 routing 021000021"},
        )
        assert scrub_res.status_code == 200
        assert scrub_res.json()["redaction_count"] == 3
        for raw_secret in RAW_PII_SECRETS:
            assert raw_secret not in scrub_res.text

        run_res = client.post("/demo/run")
        assert run_res.status_code == 200
        assert run_res.json()["scenarios"]["chicago_dnc"]["rule_triggered"] == "DNC_REGISTRY"

    assert list(tmp_path.glob("*.db*")) == []


def test_http_sidecar_full_lifecycle(tmp_path: Path) -> None:
    db_path = tmp_path / "sidecar_e2e.db"
    policy = PolicyConfig(
        database_path=str(db_path),
        fail_closed=True,
        frequency_cap=FrequencyCapConfig(enabled=True, max_attempts=3, window_hours=24),
    )
    app = create_app(policy=policy)
    ref_time = "2026-01-15T14:00:00Z"  # 09:00 EST / 08:00 CST / 06:00 PST

    with TestClient(app) as client:
        # 1. Add Chicago number to DNC -> check must block (and invalid DNC returns sanitized 422)
        bad_dnc = client.post("/v1/dnc/add", json={"phone_number": "555-CALL-NOW"})
        assert bad_dnc.status_code == 422
        assert "555-CALL-NOW" not in bad_dnc.text

        dnc_add = client.post(
            "/v1/dnc/add",
            json={
                "phone_number": "+13125550144",
                "reason": "e2e_opt_out",
                "source": "http_test",
            },
        )
        assert dnc_add.status_code == 200
        assert dnc_add.json()["masked_phone"] == "+1312***0144"

        dnc_check = client.post(
            "/v1/check",
            json={"phone_number": "+13125550144", "reference_time_utc": ref_time},
        )
        assert dnc_check.status_code == 200
        assert dnc_check.json()["allowed"] is False
        assert dnc_check.json()["rule_triggered"] == "DNC_REGISTRY"

        # 2. EST allowed vs PST quiet-hours blocked
        est_res = client.post(
            "/v1/check",
            json={"phone_number": "+12125550199", "reference_time_utc": ref_time},
        )
        assert est_res.status_code == 200
        assert est_res.json()["allowed"] is True
        assert est_res.json()["rule_triggered"] == "NONE"

        pst_res = client.post(
            "/v1/check",
            json={"phone_number": "+14155552671", "reference_time_utc": ref_time},
        )
        assert pst_res.status_code == 200
        assert pst_res.json()["allowed"] is False
        assert pst_res.json()["rule_triggered"] == "QUIET_HOURS"

        # 3. 4th retry blocked by frequency cap (max_attempts=3)
        for attempt in range(1, 4):
            retry_res = client.post(
                "/v1/check",
                json={"phone_number": "+17375550188", "reference_time_utc": ref_time},
            )
            assert retry_res.status_code == 200
            assert retry_res.json()["allowed"] is True
            assert retry_res.json()["attempts_in_window"] == attempt

        cap_res = client.post(
            "/v1/check",
            json={"phone_number": "+17375550188", "reference_time_utc": ref_time},
        )
        assert cap_res.status_code == 200
        assert cap_res.json()["allowed"] is False
        assert cap_res.json()["rule_triggered"] == "FREQUENCY_CAP"
        assert cap_res.json()["attempts_in_window"] == 3

        # 4. Invalid phone number fails closed without leaking input
        invalid_res = client.post(
            "/v1/check",
            json={"phone_number": "555-CALL-NOW", "reference_time_utc": ref_time},
        )
        assert invalid_res.status_code == 200
        assert invalid_res.json()["allowed"] is False
        assert invalid_res.json()["rule_triggered"] == "INVALID_NUMBER"
        assert invalid_res.json()["masked_phone"] == "<invalid>"
        assert "555-CALL-NOW" not in invalid_res.text

        # 5. Scrub endpoint redacts SSN, credit card, and routing number
        scrub_res = client.post(
            "/v1/scrub",
            json={"text": ("SSN 123-45-6789, card 4111-1111-1111-1111, ABA routing 021000021.")},
        )
        assert scrub_res.status_code == 200
        scrub_body = scrub_res.json()
        assert scrub_body["redaction_count"] == 3
        assert scrub_body["pii_types_found"] == ["CREDIT_CARD", "ROUTING_NUMBER", "SSN"]
        for raw_secret in RAW_PII_SECRETS:
            assert raw_secret not in scrub_res.text

    _assert_zero_raw_pii_in_db(db_path, RAW_PHONES + RAW_PII_SECRETS)


def test_cross_surface_cli_http_audit_and_immutability(tmp_path: Path) -> None:
    db_path = tmp_path / "cross_surface.db"
    policy_path = _write_policy_yaml(tmp_path, db_path, max_attempts=3)
    ref_time = "2026-01-15T14:00:00Z"

    # 1. Add DNC entry via CLI `dnc-add`
    cli_add = runner.invoke(
        cli_app,
        [
            "dnc-add",
            "+13125550144",
            "--config",
            str(policy_path),
            "--db",
            str(db_path),
            "--reason",
            "cli_opt_out",
            "--source",
            "cli",
        ],
    )
    assert cli_add.exit_code == 0
    assert "+1312***0144" in cli_add.stdout
    assert "+13125550144" not in cli_add.stdout

    # 2. Verify FastAPI sidecar reading the same SQLite DB blocks the CLI-added DNC number
    http_app = create_app(config_path=policy_path, db_path=db_path)
    with TestClient(http_app) as client:
        dnc_check = client.post(
            "/v1/check",
            json={
                "phone_number": "(312) 555-0144 ext. 12",
                "channel": "voice",
                "agent_id": "cross-surface-agent",
                "reference_time_utc": ref_time,
            },
        )
        assert dnc_check.status_code == 200
        assert dnc_check.json()["allowed"] is False
        assert dnc_check.json()["rule_triggered"] == "DNC_REGISTRY"
        assert dnc_check.json()["masked_phone"] == "+1312***0144"

        allow_check = client.post(
            "/v1/check",
            json={
                "phone_number": "+12125550199",
                "channel": "voice",
                "agent_id": "cross-surface-agent",
                "reference_time_utc": ref_time,
            },
        )
        assert allow_check.status_code == 200
        assert allow_check.json()["allowed"] is True

    # 3. Also evaluate SF quiet-hours check via CLI `check --fail-on-block` against same DB
    cli_check_sf = runner.invoke(
        cli_app,
        [
            "check",
            "+14155552671",
            "--config",
            str(policy_path),
            "--db",
            str(db_path),
            "--at",
            ref_time,
            "--fail-on-block",
            "--json",
        ],
    )
    assert cli_check_sf.exit_code == 2
    sf_payload = json.loads(cli_check_sf.stdout)
    assert sf_payload["rule_triggered"] == "QUIET_HOURS"
    assert sf_payload["masked_phone"] == "+1415***2671"

    # 4. Inspect immutable audit log via CLI `audit --json`
    cli_audit = runner.invoke(
        cli_app,
        [
            "audit",
            "--db",
            str(db_path),
            "--config",
            str(policy_path),
            "--json",
        ],
    )
    assert cli_audit.exit_code == 0
    records = json.loads(cli_audit.stdout)
    assert len(records) == 3
    # Newest first
    assert records[0]["masked_phone"] == "+1415***2671"
    assert records[0]["status"] == "BLOCKED"
    assert records[0]["rule_triggered"] == "QUIET_HOURS"
    assert records[1]["masked_phone"] == "+1212***0199"
    assert records[1]["status"] == "ALLOWED"
    assert records[1]["rule_triggered"] == "NONE"
    assert records[2]["masked_phone"] == "+1312***0144"
    assert records[2]["status"] == "BLOCKED"
    assert records[2]["rule_triggered"] == "DNC_REGISTRY"
    for forbidden in RAW_PHONES + RAW_PII_SECRETS:
        assert forbidden not in cli_audit.stdout

    # 5. Verify SQLite triggers prevent UPDATE and DELETE tampering on compliance_audit_log
    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE compliance_audit_log SET status = 'ALLOWED' WHERE id = 1")

        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("DELETE FROM compliance_audit_log WHERE id = 1")
    finally:
        conn.close()

    # 6. Verify zero raw PII appears in any compliance table
    _assert_zero_raw_pii_in_db(db_path, RAW_PHONES + RAW_PII_SECRETS)
