"""Integration tests for the CallGate AI FastAPI sidecar server."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from callgate import __version__
from callgate.config import FrequencyCapConfig, PolicyConfig
from callgate.server import create_app


def _make_policy(db_path: Path, max_attempts: int = 3) -> PolicyConfig:
    return PolicyConfig(
        database_path=str(db_path),
        frequency_cap=FrequencyCapConfig(enabled=True, max_attempts=max_attempts, window_hours=24),
    )


def test_health_endpoint(tmp_path: Path) -> None:
    app = create_app(policy=_make_policy(tmp_path / "server.db"))
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "callgate-ai",
        "version": __version__,
    }


def test_check_allow_quiet_hours_dnc_and_frequency_cap(tmp_path: Path) -> None:
    app = create_app(policy=_make_policy(tmp_path / "gate.db", max_attempts=2))
    morning_utc = "2026-01-15T13:30:00Z"  # NYC 08:30 EST, SF 05:30 PST

    with TestClient(app) as client:
        # Allowed (NYC 08:30 EST) - attempt 1/2
        allow1 = client.post(
            "/v1/check",
            json={
                "phone_number": "+12125550143",
                "channel": "voice",
                "agent_id": "sales-bot",
                "reference_time_utc": morning_utc,
            },
        )
        assert allow1.status_code == 200
        body1 = allow1.json()
        assert body1["allowed"] is True
        assert body1["status"] == "ALLOWED"
        assert body1["rule_triggered"] == "NONE"
        assert body1["attempts_in_window"] == 1
        assert body1["audit_id"] is not None

        # Blocked by quiet hours (SF 05:30 PST)
        qh = client.post(
            "/v1/check",
            json={
                "phone_number": "+14155552671",
                "channel": "sms",
                "reference_time_utc": morning_utc,
            },
        )
        assert qh.status_code == 200
        qh_body = qh.json()
        assert qh_body["allowed"] is False
        assert qh_body["status"] == "BLOCKED"
        assert qh_body["rule_triggered"] == "QUIET_HOURS"
        assert qh_body["recipient_timezone"] == "America/Los_Angeles"

        # Allowed - attempt 2/2
        allow2 = client.post(
            "/v1/check",
            json={
                "phone_number": "+12125550143",
                "channel": "voice",
                "reference_time_utc": morning_utc,
            },
        )
        assert allow2.status_code == 200
        assert allow2.json()["allowed"] is True
        assert allow2.json()["attempts_in_window"] == 2

        # Blocked by frequency cap (attempt 3 > max 2)
        cap = client.post(
            "/v1/check",
            json={
                "phone_number": "+12125550143",
                "channel": "voice",
                "reference_time_utc": morning_utc,
            },
        )
        assert cap.status_code == 200
        cap_body = cap.json()
        assert cap_body["allowed"] is False
        assert cap_body["rule_triggered"] == "FREQUENCY_CAP"
        assert cap_body["attempts_in_window"] == 2

        # Add number to DNC and verify block (including extension bypass attempt)
        dnc_add = client.post(
            "/v1/dnc/add",
            json={
                "phone_number": "(212) 555-0143",
                "reason": "stop_request",
                "source": "api",
            },
        )
        assert dnc_add.status_code == 200
        dnc_entry = dnc_add.json()
        assert dnc_entry["masked_phone"] == "+1212***0143"
        assert "2125550143" not in dnc_entry["masked_phone"]

        dnc_block = client.post(
            "/v1/check",
            json={
                "phone_number": "+12125550143 ext. 55",
                "channel": "voice",
                "reference_time_utc": morning_utc,
            },
        )
        assert dnc_block.status_code == 200
        assert dnc_block.json()["allowed"] is False
        assert dnc_block.json()["rule_triggered"] == "DNC_REGISTRY"


def test_dnc_add_invalid_returns_sanitized_422(tmp_path: Path) -> None:
    app = create_app(policy=_make_policy(tmp_path / "dnc_invalid.db"))
    raw_bad = "INVALID-RAW-999-SECRET"
    with TestClient(app) as client:
        response = client.post(
            "/v1/dnc/add",
            json={"phone_number": raw_bad, "reason": "opt_out"},
        )
    assert response.status_code == 422
    assert raw_bad not in response.text


def test_scrub_endpoint(tmp_path: Path) -> None:
    app = create_app(policy=_make_policy(tmp_path / "scrub.db"))
    with TestClient(app) as client:
        response = client.post(
            "/v1/scrub",
            json={"text": ("Card 4532-0151-1283-0366, SSN: 123456789, routing 021000021.")},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["redaction_count"] == 3
    assert body["pii_types_found"] == ["CREDIT_CARD", "ROUTING_NUMBER", "SSN"]
    assert body["scrubbed_text"] == (
        "Card [REDACTED_CREDIT_CARD], SSN: [REDACTED_SSN], routing [REDACTED_ROUTING_NUMBER]."
    )
    for raw in ("4532-0151-1283-0366", "123456789", "021000021"):
        assert raw not in response.text
