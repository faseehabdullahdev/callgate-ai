"""Adversarial compliance and security audit regression tests for CallGate AI.

Covers four audit domains:
1. Zero raw PII leakage across exceptions, HTTP 422/500, CLI, models, scrubber, and SQLite.
2. Phone normalization bypasses (missing ``+``, extensions, ``00``/``011``, Unicode/control,
   international, toll-free/multi-TZ, malformed/SQLi payloads).
3. Timezone DST transitions (2026 spring-forward & fall-back), exact boundaries, overnight window.
4. SQLite parameterization audit, SQL injection payloads, and high-concurrency ``BEGIN IMMEDIATE``.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import json
import sqlite3
import sys
from datetime import UTC, datetime, time
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from callgate.cli import app as cli_app
from callgate.config import FrequencyCapConfig, PolicyConfig, QuietHoursConfig
from callgate.models import Channel, DecisionStatus, GateRequest, RuleTriggered
from callgate.rules import RuleEngine, normalize_phone, resolve_timezones
from callgate.scrubber import scrub_text
from callgate.sdk import CallGate
from callgate.server import create_app
from callgate.store import ComplianceStore

runner = CliRunner()

_REPO_ROOT = Path(__file__).resolve().parents[1]
_STORE_PATH = _REPO_ROOT / "src" / "callgate" / "store.py"
_DEMO_PATH = _REPO_ROOT / "demo" / "mock_voice_agent.py"
_WEBHOOK_PATH = _REPO_ROOT / "examples" / "vapi_webhook_example.py"

COMPLIANCE_TABLES = ("dnc_registry", "contact_attempts", "compliance_audit_log")

SECRET_SSN = "123-45-6789"
SECRET_SSN_DIGITS = "123456789"
SECRET_CARD = "4532-0151-1283-0366"
SECRET_CARD_DIGITS = "4532015112830366"
SECRET_ROUTING = "021000021"
SECRET_PHONE = "+14155552671"
SECRET_PHONE_DIGITS = "4155552671"


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _make_policy(
    db_path: Path,
    *,
    max_attempts: int = 3,
    quiet_hours: QuietHoursConfig | None = None,
    fail_closed: bool = True,
) -> PolicyConfig:
    return PolicyConfig(
        database_path=str(db_path),
        fail_closed=fail_closed,
        quiet_hours=quiet_hours if quiet_hours is not None else QuietHoursConfig(),
        frequency_cap=FrequencyCapConfig(enabled=True, max_attempts=max_attempts, window_hours=24),
    )


def _dump_all_tables(db_path: Path) -> str:
    conn = sqlite3.connect(db_path)
    try:
        chunks: list[str] = []
        for table in COMPLIANCE_TABLES:
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            for row in rows:
                chunks.append(" | ".join("" if cell is None else str(cell) for cell in row))
        return "\n".join(chunks)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. Zero raw PII leakage
# ---------------------------------------------------------------------------


async def test_invalid_phone_secrets_never_leak_in_decision_db_or_exceptions(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "pii_leak.db"
    policy = _make_policy(db_path)
    forbidden_inputs = [
        SECRET_SSN,
        SECRET_SSN_DIGITS,
        SECRET_CARD,
        SECRET_CARD_DIGITS,
        SECRET_ROUTING,
        f"{SECRET_PHONE}abc",
        f"phone:{SECRET_PHONE}",
    ]

    async with CallGate(policy=policy, db_path=db_path) as gate:
        for bad_input in forbidden_inputs:
            decision = await gate.check(bad_input)
            assert decision.allowed is False
            assert decision.status == DecisionStatus.BLOCKED
            assert decision.rule_triggered == RuleTriggered.INVALID_NUMBER
            assert decision.masked_phone == "<invalid>"
            serialized = decision.model_dump_json()
            assert bad_input not in serialized
            assert SECRET_SSN not in serialized
            assert SECRET_CARD not in serialized
            assert SECRET_CARD_DIGITS not in serialized
            assert SECRET_ROUTING not in serialized
            assert SECRET_PHONE not in serialized

            with pytest.raises(ValueError) as exc_info:
                await gate.add_dnc(bad_input)
            assert bad_input not in str(exc_info.value)

        # Also check sync error path fails closed without leaking exception details.
        with patch.object(
            gate.store,
            "is_dnc_sync",
            side_effect=RuntimeError(f"boom {SECRET_PHONE} {SECRET_SSN} {SECRET_CARD}"),
        ):
            sync_err = gate.check_sync(SECRET_PHONE)
        assert sync_err.allowed is False
        assert sync_err.rule_triggered == RuleTriggered.INTERNAL_ERROR
        for secret in (SECRET_PHONE, SECRET_SSN, SECRET_CARD, "boom"):
            assert secret not in sync_err.model_dump_json()

    # Defense-in-depth: direct store.append_audit masks raw E.164 AND hides non-E.164 secrets.
    store = ComplianceStore(db_path)
    await store.append_audit(
        status=DecisionStatus.ALLOWED,
        masked_phone=SECRET_PHONE,
        channel=Channel.VOICE,
        rule_triggered=RuleTriggered.NONE,
        reason="defense_in_depth_async",
    )
    store.append_audit_sync(
        status=DecisionStatus.ALLOWED,
        masked_phone="+12125550199",
        channel=Channel.SMS,
        rule_triggered=RuleTriggered.NONE,
        reason="defense_in_depth_sync",
    )
    for leaked_candidate in (
        SECRET_SSN,
        SECRET_CARD,
        SECRET_ROUTING,
        "(415) 555-2671",
        f"{SECRET_PHONE} ext 42",
    ):
        await store.append_audit(
            status=DecisionStatus.BLOCKED,
            masked_phone=leaked_candidate,
            channel=Channel.VOICE,
            rule_triggered=RuleTriggered.INVALID_NUMBER,
            reason="defense_in_depth_non_e164_async",
        )
        store.append_audit_sync(
            status=DecisionStatus.BLOCKED,
            masked_phone=leaked_candidate,
            channel=Channel.VOICE,
            rule_triggered=RuleTriggered.INVALID_NUMBER,
            reason="defense_in_depth_non_e164_sync",
        )
    store.append_audit_sync(
        status=DecisionStatus.BLOCKED,
        masked_phone=123456789,  # type: ignore[arg-type]
        channel=Channel.VOICE,
        rule_triggered=RuleTriggered.INVALID_NUMBER,
        reason="defense_in_depth_non_str",
    )

    with pytest.raises(ValueError, match="non-negative"):
        await store.list_audit_logs(limit=-1)
    with pytest.raises(ValueError, match="non-negative"):
        store.list_audit_logs_sync(limit=-5)

    db_dump = _dump_all_tables(db_path)
    for secret in (
        SECRET_SSN,
        SECRET_SSN_DIGITS,
        SECRET_CARD,
        SECRET_CARD_DIGITS,
        SECRET_ROUTING,
        SECRET_PHONE,
        SECRET_PHONE_DIGITS,
        "+12125550199",
    ):
        assert secret not in db_dump
    assert "+1415***2671" in db_dump
    assert "+1212***0199" in db_dump


def test_http_422_and_500_never_leak_raw_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "http_sanitized.db"
    policy = _make_policy(db_path, fail_closed=False)
    app = create_app(policy=policy)

    malformed_cases = [
        (
            "/v1/check",
            {
                "content": f'{{"phone_number": "{SECRET_SSN}", "card": "{SECRET_CARD}",',
                "headers": {"Content-Type": "application/json"},
            },
        ),
        ("/v1/check", {"json": {"phone_number": int(SECRET_CARD_DIGITS)}}),
        (
            "/v1/check",
            {"json": {"phone_number": SECRET_PHONE, "channel": SECRET_SSN}},
        ),
        (
            "/v1/check",
            {"json": {"phone_number": SECRET_PHONE, "reference_time_utc": SECRET_SSN}},
        ),
        ("/v1/dnc/add", {"json": {"phone_number": 14155552671}}),
        ("/v1/scrub", {"json": {"text": int(SECRET_CARD_DIGITS)}}),
        ("/v1/scrub", {"json": {"unexpected": SECRET_SSN, "routing": SECRET_ROUTING}}),
        ("/v1/check", {"json": [int(SECRET_CARD_DIGITS)]}),
        ("/v1/check", {"json": SECRET_SSN}),
    ]

    with TestClient(app, raise_server_exceptions=False) as client:
        for url, kwargs in malformed_cases:
            response = client.post(url, **kwargs)
            assert response.status_code == 422
            body = response.text
            assert '"input"' not in body
            for secret in (
                SECRET_SSN,
                SECRET_SSN_DIGITS,
                SECRET_CARD,
                SECRET_CARD_DIGITS,
                SECRET_ROUTING,
                SECRET_PHONE,
                "14155552671",
            ):
                assert secret not in body

        # Force an unhandled 500 (fail_closed=False bypasses RuleEngine catch)
        with patch.object(
            app.state.gate.store,
            "is_dnc",
            side_effect=RuntimeError(f"crash {SECRET_PHONE} {SECRET_SSN} {SECRET_CARD}"),
        ):
            err_resp = client.post(
                "/v1/check",
                json={"phone_number": SECRET_PHONE},
            )
        assert err_resp.status_code == 500
        assert err_resp.json() == {"detail": "Internal compliance server error."}
        for secret in (SECRET_PHONE, SECRET_SSN, SECRET_CARD, "crash"):
            assert secret not in err_resp.text


def test_demo_and_webhook_apps_sanitize_validation_errors(tmp_path: Path) -> None:
    demo_mod = _load_module("mock_voice_agent_audit", _DEMO_PATH)
    webhook_mod = _load_module("vapi_webhook_audit", _WEBHOOK_PATH)

    demo_app = demo_mod.create_demo_app(db_path=tmp_path / "demo_audit.db")
    with TestClient(demo_app) as client:
        resp = client.post("/demo/call", json={"phone_number": int(SECRET_CARD_DIGITS)})
        assert resp.status_code == 422
        assert SECRET_CARD_DIGITS not in resp.text
        assert '"input"' not in resp.text

    gate = CallGate(policy=_make_policy(tmp_path / "webhook_audit.db"))
    webhook_app = webhook_mod.create_webhook_app(gate=gate)
    with TestClient(webhook_app) as client:
        bad_ts = client.post(
            "/webhooks/pre-call",
            json={"phone_number": SECRET_PHONE, "reference_time_utc": SECRET_SSN},
        )
        assert bad_ts.status_code == 422
        assert SECRET_SSN not in bad_ts.text
        assert SECRET_PHONE not in bad_ts.text

        ignored = client.post(
            "/webhooks/voice",
            json={"event_type": f"unknown-{SECRET_SSN}"},
        )
        assert ignored.status_code == 200
        assert ignored.json() == {"status": "ignored"}
        assert SECRET_SSN not in ignored.text

        bad_json = client.post(
            "/webhooks/pre-call",
            content=f'{{"phone_number": "{SECRET_CARD}",',
            headers={"Content-Type": "application/json"},
        )
        assert bad_json.status_code == 422
        assert SECRET_CARD not in bad_json.text
        assert '"input"' not in bad_json.text


def test_cli_never_leaks_invalid_phone_or_timestamp_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_audit.db"
    for bad_phone in (SECRET_SSN, SECRET_CARD, SECRET_ROUTING):
        check_res = runner.invoke(
            cli_app,
            ["check", bad_phone, "--db", str(db_path), "--json"],
        )
        assert check_res.exit_code == 0
        payload = json.loads(check_res.stdout)
        assert payload["masked_phone"] == "<invalid>"
        assert bad_phone not in check_res.stdout

        dnc_res = runner.invoke(
            cli_app,
            ["dnc-add", bad_phone, "--db", str(db_path)],
        )
        assert dnc_res.exit_code == 1
        assert bad_phone not in dnc_res.stdout

    bad_at_res = runner.invoke(
        cli_app,
        ["check", SECRET_PHONE, "--db", str(db_path), "--at", SECRET_SSN],
    )
    assert bad_at_res.exit_code == 1
    assert SECRET_SSN not in bad_at_res.stdout
    assert SECRET_PHONE not in bad_at_res.stdout

    bad_yaml = tmp_path / "bad_policy.yaml"
    bad_yaml.write_text(f'quiet_hours:\n  fallback_timezone: "{SECRET_SSN}"\n', encoding="utf-8")
    val_res = runner.invoke(cli_app, ["validate", "--config", str(bad_yaml)])
    assert val_res.exit_code == 1
    assert SECRET_SSN not in val_res.stdout

    chk_yaml_res = runner.invoke(
        cli_app,
        ["check", SECRET_PHONE, "--config", str(bad_yaml), "--db", str(db_path)],
    )
    assert chk_yaml_res.exit_code == 1
    assert SECRET_SSN not in chk_yaml_res.stdout
    assert SECRET_PHONE not in chk_yaml_res.stdout

    malformed_yaml = tmp_path / "malformed_policy.yaml"
    malformed_yaml.write_text(f"secret: {SECRET_CARD}\nbad: [\n", encoding="utf-8")
    mal_res = runner.invoke(cli_app, ["validate", "--config", str(malformed_yaml)])
    assert mal_res.exit_code == 1
    assert SECRET_CARD not in mal_res.stdout

    markup_res = runner.invoke(
        cli_app,
        ["scrub", f"SSN {SECRET_SSN} [red]literal[/red]"],
    )
    assert markup_res.exit_code == 0
    assert SECRET_SSN not in markup_res.stdout
    assert "[REDACTED_SSN]" in markup_res.stdout
    assert "[red]literal[/red]" in markup_res.stdout


@pytest.mark.parametrize(
    ("text", "secret", "expected_token"),
    [
        (f"SSN is: {SECRET_SSN_DIGITS}", SECRET_SSN_DIGITS, "[REDACTED_SSN]"),
        (f"SSN #: {SECRET_SSN_DIGITS}", SECRET_SSN_DIGITS, "[REDACTED_SSN]"),
        (
            "card 4532\u00a00151\u00a01283\u00a00366",
            "4532\u00a00151\u00a01283\u00a00366",
            "[REDACTED_CREDIT_CARD]",
        ),
        (
            "card 4532\u200b0151\u200b1283\u200b0366",
            "4532\u200b0151\u200b1283\u200b0366",
            "[REDACTED_CREDIT_CARD]",
        ),
        ("SSN 123\u201345\u20136789", "123\u201345\u20136789", "[REDACTED_SSN]"),
        ("SSN 123\u00a045\u00a06789", "123\u00a045\u00a06789", "[REDACTED_SSN]"),
        (
            "SSN 123\u200b-\u200b45\u200b-\u200b6789",
            "123\u200b-\u200b45\u200b-\u200b6789",
            "[REDACTED_SSN]",
        ),
        ("SSN 123\u200b45\u200b6789", "123\u200b45\u200b6789", "[REDACTED_SSN]"),
        ("SSN:\u00a0123456789", "123456789", "[REDACTED_SSN]"),
        ("SSN\n123456789", "123456789", "[REDACTED_SSN]"),
        ("SS# 123456789", "123456789", "[REDACTED_SSN]"),
        ("SSN: 1234\u200b56789", "1234\u200b56789", "[REDACTED_SSN]"),
        (
            "card 4532\u200b-\u200b0151\u200b-\u200b1283\u200b-\u200b0366",
            "4532\u200b-\u200b0151\u200b-\u200b1283\u200b-\u200b0366",
            "[REDACTED_CREDIT_CARD]",
        ),
        ("card 4532  0151  1283  0366", "4532  0151  1283  0366", "[REDACTED_CREDIT_CARD]"),
        (
            "card 4532\u00ad0151\u00ad1283\u00ad0366",
            "4532\u00ad0151\u00ad1283\u00ad0366",
            "[REDACTED_CREDIT_CARD]",
        ),
        ("card 4532\t0151\t1283\t0366", "4532\t0151\t1283\t0366", "[REDACTED_CREDIT_CARD]"),
        ("routing 021\u200b000021", "021\u200b000021", "[REDACTED_ROUTING_NUMBER]"),
        (
            "card \uff14\uff15\uff13\uff12\uff10\uff11\uff15\uff11"
            "\uff11\uff12\uff18\uff13\uff10\uff13\uff16\uff16",
            "\uff14\uff15\uff13\uff12\uff10\uff11\uff15\uff11"
            "\uff11\uff12\uff18\uff13\uff10\uff13\uff16\uff16",
            "[REDACTED_CREDIT_CARD]",
        ),
        (
            "SSN \uff11\uff12\uff13-\uff14\uff15-\uff16\uff17\uff18\uff19",
            "\uff11\uff12\uff13-\uff14\uff15-\uff16\uff17\uff18\uff19",
            "[REDACTED_SSN]",
        ),
        (
            "routing \uff10\uff12\uff11\uff10\uff10\uff10\uff10\uff12\uff11",
            "\uff10\uff12\uff11\uff10\uff10\uff10\uff10\uff12\uff11",
            "[REDACTED_ROUTING_NUMBER]",
        ),
    ],
)
def test_scrubber_catches_obfuscated_separators_and_context(
    text: str,
    secret: str,
    expected_token: str,
) -> None:
    result = scrub_text(text)
    assert result.redaction_count == 1
    assert expected_token in result.scrubbed_text
    assert secret not in result.scrubbed_text
    assert secret not in result.model_dump_json()


def test_scrubber_rejects_overlong_unicode_dash_cards() -> None:
    overlong = "4532\u20130151\u20131283\u20130366\u20139999"
    result = scrub_text(f"Ref {overlong} stays intact.")
    assert result.redaction_count == 0
    assert result.scrubbed_text == f"Ref {overlong} stays intact."


# ---------------------------------------------------------------------------
# 2. Phone number normalization bypasses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("variant", "expected"),
    [
        ("415-555-2671", "+14155552671"),
        ("(415) 555-2671", "+14155552671"),
        ("415.555.2671", "+14155552671"),
        ("+14155552671 ext 42", "+14155552671"),
        ("+14155552671 ext. 42", "+14155552671"),
        ("+14155552671 ext-42", "+14155552671"),
        ("(415) 555-2671 x9", "+14155552671"),
        ("+14155552671;ext=123", "+14155552671"),
        ("+14155552671;EXT=999", "+14155552671"),
        ("+14155552671, ext 42", "+14155552671"),
        ("0014155552671", "+14155552671"),
        ("00 1 415 555 2671", "+14155552671"),
        ("00 1 (415) 555-2671 ext 42", "+14155552671"),
        ("001.415.555.2671", "+14155552671"),
        ("01114155552671", "+14155552671"),
        ("011-1-415-555-2671", "+14155552671"),
        ("00442079460958", "+442079460958"),
        ("00(44)2079460958", "+442079460958"),
        ("011442079460958", "+442079460958"),
        ("\u200b+14155552671\u200b", "+14155552671"),
        ("\u00a0+1\u00a0415\u00a0555\u00a02671\n", "+14155552671"),
        ("\r\n+1\t415\t555\t2671  ", "+14155552671"),
        ("\u202e+14155552671", "+14155552671"),
        ("+1\u0664\u0661\u0665\u0665\u0665\u0665\u0662\u0666\u0667\u0661", "+14155552671"),
        ("+442079460958", "+442079460958"),
        ("+61293744000", "+61293744000"),
    ],
)
def test_normalize_phone_canonicalizes_bypass_variants(variant: str, expected: str) -> None:
    assert normalize_phone(variant, default_region="US") == expected


@pytest.mark.parametrize(
    "bad_phone",
    [
        "555-CALL-NOW",
        "+14155552671abc",
        "'; DROP TABLE dnc_registry; --",
        "+14155552671 ext 42 ext 99",
        "+14155552671\x00",
        "+14155552671\x07",
        "+14155552671\x0b",
        "+14155552671\x0c",
        "+1415\x0b5552671",
        "00+14155552671",
        "tel:+14155552671",
        "+14155552671;ext=42;foo=bar",
        "+14155552671,123",
        "415\u2013555\u20132671",
        "1" * 10000,
        "+1" + "4" * 200,
        "\uff0b\uff11\uff14\uff11\uff15\uff15\uff15\uff15\uff12\uff16\uff17\uff11",
        SECRET_CARD_DIGITS,
        SECRET_SSN,
        SECRET_ROUTING,
    ],
)
def test_normalize_phone_rejects_malformed_control_and_injection(bad_phone: str) -> None:
    assert normalize_phone(bad_phone, default_region="US") is None


async def test_dnc_blocks_all_normalization_bypass_variants(tmp_path: Path) -> None:
    db_path = tmp_path / "dnc_bypass.db"
    policy = _make_policy(db_path)
    store = ComplianceStore(db_path)
    await store.initialize()
    await store.add_dnc(SECRET_PHONE, reason="opt_out", source="audit_test")
    engine = RuleEngine(policy, store)
    midday_utc = datetime(2026, 1, 15, 20, 0, tzinfo=UTC)

    variants = (
        "415-555-2671",
        "(415) 555-2671",
        "+14155552671 ext 42",
        "+14155552671 ext. 42",
        "+14155552671 ext-42",
        "(415) 555-2671 x9",
        "+14155552671;ext=123",
        "0014155552671",
        "\u200b\u00a0+14155552671\r\n",
        "+1\u0664\u0661\u0665\u0665\u0665\u0665\u0662\u0666\u0667\u0661",
    )
    for variant in variants:
        decision = await engine.evaluate(
            GateRequest(phone_number=variant, reference_time_utc=midday_utc)
        )
        assert decision.allowed is False
        assert decision.rule_triggered == RuleTriggered.DNC_REGISTRY
        assert decision.masked_phone == "+1415***2671"


async def test_international_and_toll_free_conservative_behavior(tmp_path: Path) -> None:
    db_path = tmp_path / "intl_tollfree.db"
    policy = _make_policy(db_path)
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    assert "Europe/London" in resolve_timezones("+442079460958")
    assert "Australia/Sydney" in resolve_timezones("+61293744000")

    # 2026-01-15T22:00:00Z -> London 22:00 GMT (BLOCKED), Sydney 09:00 AEDT next day (ALLOWED)
    ref_utc = datetime(2026, 1, 15, 22, 0, tzinfo=UTC)
    uk_dec = await engine.evaluate(
        GateRequest(phone_number="00442079460958", reference_time_utc=ref_utc)
    )
    assert uk_dec.allowed is False
    assert uk_dec.rule_triggered == RuleTriggered.QUIET_HOURS
    assert uk_dec.recipient_timezone == "Europe/London"

    au_dec = await engine.evaluate(
        GateRequest(phone_number="+61293744000", reference_time_utc=ref_utc)
    )
    assert au_dec.allowed is True
    assert au_dec.recipient_timezone == "Australia/Sydney"

    # Toll-free +18005550199 spans 40+ NANP/territory zones; any quiet zone forces BLOCKED.
    toll_free_zones = resolve_timezones("+18005550199")
    assert len(toll_free_zones) > 10
    for hour in (2, 8, 12, 14, 18, 20):
        tf_dec = await engine.evaluate(
            GateRequest(
                phone_number="+18005550199",
                reference_time_utc=datetime(2026, 1, 15, hour, 0, tzinfo=UTC),
                record_attempt=False,
            )
        )
        assert tf_dec.allowed is False
        assert tf_dec.rule_triggered == RuleTriggered.QUIET_HOURS


# ---------------------------------------------------------------------------
# 3. Timezone DST & boundary edge cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("phone", "utc_iso", "expected_allowed", "expected_rule", "expected_local_substr"),
    [
        # US DST spring-forward gap (2026-03-08 02:00 EST jumps to 03:00 EDT at 07:00Z)
        (
            "+12125550199",
            "2026-03-08T06:59:59Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "01:59:59-05:00",
        ),
        (
            "+12125550199",
            "2026-03-08T07:00:00Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "03:00:00-04:00",
        ),
        # US DST spring-forward (2026-03-08): NY shifts EST (-05:00) -> EDT (-04:00) at 07:00Z
        (
            "+12125550199",
            "2026-03-08T11:59:59Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "07:59:59-04:00",
        ),
        ("+12125550199", "2026-03-08T12:00:00Z", True, RuleTriggered.NONE, "08:00:00-04:00"),
        ("+12125550199", "2026-03-08T12:59:59Z", True, RuleTriggered.NONE, "08:59:59-04:00"),
        # LA spring-forward (2026-03-08): PST (-08:00) -> PDT (-07:00) at 10:00Z
        (
            "+14155552671",
            "2026-03-08T14:59:59Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "07:59:59-07:00",
        ),
        ("+14155552671", "2026-03-08T15:00:00Z", True, RuleTriggered.NONE, "08:00:00-07:00"),
        # US DST fall-back (2026-11-01): ambiguous 01:30 hour both EDT (-04:00) and EST (-05:00)
        (
            "+12125550199",
            "2026-11-01T05:30:00Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "01:30:00-04:00",
        ),
        (
            "+12125550199",
            "2026-11-01T06:30:00Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "01:30:00-05:00",
        ),
        # US DST fall-back fold boundary (2026-11-01 01:59:59 EDT -> 01:00:00 EST at 06:00Z)
        (
            "+12125550199",
            "2026-11-01T05:59:59Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "01:59:59-04:00",
        ),
        (
            "+12125550199",
            "2026-11-01T06:00:00Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "01:00:00-05:00",
        ),
        # US non-DST zones (Arizona summer MST -07:00, Hawaii winter HST -10:00)
        (
            "+16025550199",
            "2026-07-15T14:59:59Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "07:59:59-07:00",
        ),
        ("+16025550199", "2026-07-15T15:00:00Z", True, RuleTriggered.NONE, "08:00:00-07:00"),
        (
            "+18085550199",
            "2026-01-15T17:59:59Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "07:59:59-10:00",
        ),
        ("+18085550199", "2026-01-15T18:00:00Z", True, RuleTriggered.NONE, "08:00:00-10:00"),
        # US DST fall-back evening cutoff (2026-11-01 local in NY = 2026-11-02 UTC)
        ("+12125550199", "2026-11-02T01:59:59Z", True, RuleTriggered.NONE, "20:59:59-05:00"),
        (
            "+12125550199",
            "2026-11-02T02:00:00Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "21:00:00-05:00",
        ),
        # LA fall-back evening cutoff (2026-11-01 local in LA = 2026-11-02 UTC)
        ("+14155552671", "2026-11-02T04:59:59Z", True, RuleTriggered.NONE, "20:59:59-08:00"),
        (
            "+14155552671",
            "2026-11-02T05:00:00Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "21:00:00-08:00",
        ),
        # Exact standard-time boundaries (2026-01-15 EST)
        (
            "+12125550199",
            "2026-01-15T12:59:59Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "07:59:59-05:00",
        ),
        ("+12125550199", "2026-01-15T13:00:00Z", True, RuleTriggered.NONE, "08:00:00-05:00"),
        ("+12125550199", "2026-01-16T01:59:59Z", True, RuleTriggered.NONE, "20:59:59-05:00"),
        (
            "+12125550199",
            "2026-01-16T02:00:00Z",
            False,
            RuleTriggered.QUIET_HOURS,
            "21:00:00-05:00",
        ),
    ],
)
async def test_dst_and_exact_quiet_hour_boundaries(
    tmp_path: Path,
    phone: str,
    utc_iso: str,
    expected_allowed: bool,
    expected_rule: RuleTriggered,
    expected_local_substr: str,
) -> None:
    db_path = tmp_path / "dst.db"
    policy = _make_policy(db_path)
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    ref_utc = datetime.fromisoformat(utc_iso.replace("Z", "+00:00"))
    decision = await engine.evaluate(
        GateRequest(phone_number=phone, reference_time_utc=ref_utc, record_attempt=False)
    )
    assert decision.allowed is expected_allowed
    assert decision.rule_triggered == expected_rule
    assert decision.recipient_local_time is not None
    assert expected_local_substr in decision.recipient_local_time


@pytest.mark.parametrize(
    ("utc_iso", "expected_allowed"),
    [
        ("2026-01-16T01:59:59Z", False),  # 20:59:59 EST -> BLOCKED
        ("2026-01-16T02:00:00Z", True),  # 21:00:00 EST -> ALLOWED
        ("2026-01-16T05:00:00Z", True),  # 00:00:00 EST -> ALLOWED
        ("2026-01-16T12:59:59Z", True),  # 07:59:59 EST -> ALLOWED
        ("2026-01-16T13:00:00Z", False),  # 08:00:00 EST -> BLOCKED
    ],
)
async def test_overnight_allowed_window_boundaries(
    tmp_path: Path,
    utc_iso: str,
    expected_allowed: bool,
) -> None:
    db_path = tmp_path / "overnight.db"
    policy = _make_policy(
        db_path,
        quiet_hours=QuietHoursConfig(enabled=True, start_time=time(21, 0), end_time=time(8, 0)),
    )
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)

    ref_utc = datetime.fromisoformat(utc_iso.replace("Z", "+00:00"))
    decision = await engine.evaluate(
        GateRequest(phone_number="+12125550199", reference_time_utc=ref_utc, record_attempt=False)
    )
    assert decision.allowed is expected_allowed
    expected_rule = RuleTriggered.NONE if expected_allowed else RuleTriggered.QUIET_HOURS
    assert decision.rule_triggered == expected_rule


# ---------------------------------------------------------------------------
# 4. SQLite concurrency & SQL injection
# ---------------------------------------------------------------------------


def test_store_sql_queries_use_no_interpolation() -> None:
    source = _STORE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(_STORE_PATH))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "execute" and node.args:
                sql_arg = node.args[0]
                assert not isinstance(sql_arg, ast.JoinedStr), (
                    f"f-string SQL query forbidden at line {node.lineno}"
                )
                assert not (isinstance(sql_arg, ast.BinOp) and isinstance(sql_arg.op, ast.Mod)), (
                    f"% SQL formatting forbidden at line {node.lineno}"
                )
                assert not (isinstance(sql_arg, ast.BinOp) and isinstance(sql_arg.op, ast.Add)), (
                    f"+ SQL string concatenation forbidden at line {node.lineno}"
                )
                assert not (
                    isinstance(sql_arg, ast.Call)
                    and isinstance(sql_arg.func, ast.Attribute)
                    and sql_arg.func.attr == "format"
                ), f".format() SQL query forbidden at line {node.lineno}"


async def test_sql_injection_payloads_safely_parameterized(tmp_path: Path) -> None:
    db_path = tmp_path / "sqli.db"
    policy = _make_policy(db_path)
    payloads = [
        "'; DROP TABLE dnc_registry; --",
        '" OR 1=1; --',
        "x'); DELETE FROM compliance_audit_log; --",
    ]
    ref_utc = datetime(2026, 1, 15, 19, 0, tzinfo=UTC)

    async with CallGate(policy=policy, db_path=db_path) as gate:
        for idx, sqli in enumerate(payloads):
            # SQLi in phone_number is rejected as INVALID_NUMBER without executing SQL.
            phone_dec = await gate.check(
                sqli,
                agent_id=sqli,
                reference_time_utc=ref_utc,
                metadata={"note": sqli, "nested": [sqli]},
            )
            assert phone_dec.allowed is False
            assert phone_dec.rule_triggered == RuleTriggered.INVALID_NUMBER
            assert phone_dec.masked_phone == "<invalid>"

            # SQLi in DNC reason and source is safely stored verbatim via '?' binding.
            entry = await gate.add_dnc(
                f"+121255501{idx}0",
                reason=sqli,
                source=sqli,
            )
            assert entry.reason == sqli
            assert entry.source == sqli

        # SQLi in agent_id and metadata on an allowed call
        allowed_dec = await gate.check(
            "+13125550144",
            agent_id=payloads[0],
            reference_time_utc=ref_utc,
            metadata={"campaign": payloads[1]},
        )
        assert allowed_dec.allowed is True

        # Verify tables remain intact and triggers still hold.
        logs = await gate.list_audit_logs(limit=20)
        assert len(logs) == 4
        assert logs[0].agent_id == payloads[0]

    conn = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert set(COMPLIANCE_TABLES).issubset(tables)
        assert conn.execute("SELECT COUNT(*) FROM dnc_registry").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM compliance_audit_log").fetchone()[0] == 4
    finally:
        conn.close()


async def test_concurrent_evaluate_enforces_exact_frequency_cap(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_eval.db"
    policy = _make_policy(db_path, max_attempts=3)
    store = ComplianceStore(db_path)
    await store.initialize()
    engine = RuleEngine(policy, store)
    ref_utc = datetime(2026, 1, 15, 19, 0, tzinfo=UTC)

    decisions = await asyncio.gather(
        *[
            engine.evaluate(
                GateRequest(
                    phone_number="+12125550199",
                    channel=Channel.VOICE,
                    agent_id=f"worker-{idx}",
                    reference_time_utc=ref_utc,
                )
            )
            for idx in range(10)
        ]
    )

    allowed = [d for d in decisions if d.status == DecisionStatus.ALLOWED]
    blocked = [d for d in decisions if d.status == DecisionStatus.BLOCKED]

    assert len(allowed) == 3
    assert len(blocked) == 7
    assert all(d.rule_triggered == RuleTriggered.FREQUENCY_CAP for d in blocked)
    assert await store.count_attempts_in_window("+12125550199", ref_utc, 24) == 3
    assert len(await store.list_audit_logs(limit=20)) == 10
