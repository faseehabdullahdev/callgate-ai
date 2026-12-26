"""Unit tests for the deterministic checksum-verified PII scrubber."""

from __future__ import annotations

import pytest

from callgate.config import ScrubberConfig
from callgate.scrubber import (
    PIIScrubber,
    is_valid_routing_number,
    is_valid_ssn,
    luhn_check,
    scrub_text,
)


@pytest.mark.parametrize(
    "card_digits",
    [
        "4532015112830366",  # Visa 16
        "5425233430109903",  # Mastercard 16
        "378282246310005",  # Amex 15
    ],
)
def test_luhn_check_valid(card_digits: str) -> None:
    assert luhn_check(card_digits) is True


@pytest.mark.parametrize(
    "card_digits",
    [
        "4532015112830367",  # Invalid check digit
        "123456789012",  # Too short (12)
        "12345678901234567890",  # Too long (20)
        "4532-0151-1283-0366",  # Non-digit characters
        "",
    ],
)
def test_luhn_check_invalid(card_digits: str) -> None:
    assert luhn_check(card_digits) is False


@pytest.mark.parametrize(
    "ssn",
    ["123456789", "456789012", "899123456"],
)
def test_is_valid_ssn_valid(ssn: str) -> None:
    assert is_valid_ssn(ssn) is True


@pytest.mark.parametrize(
    "ssn",
    [
        "000123456",  # Area 000
        "666123456",  # Area 666
        "900123456",  # Area 900-999
        "999123456",  # Area 999
        "123001234",  # Group 00
        "123450000",  # Serial 0000
        "12345678",  # Too short
    ],
)
def test_is_valid_ssn_invalid(ssn: str) -> None:
    assert is_valid_ssn(ssn) is False


@pytest.mark.parametrize("routing", ["021000021", "121000358", "011000015"])
def test_is_valid_routing_number_valid(routing: str) -> None:
    assert is_valid_routing_number(routing) is True


@pytest.mark.parametrize(
    "routing",
    [
        "021000022",  # Bad checksum
        "130000006",  # Invalid prefix (13)
        "001000015",  # Invalid prefix (00)
        "12345678",  # Wrong length
    ],
)
def test_is_valid_routing_number_invalid(routing: str) -> None:
    assert is_valid_routing_number(routing) is False


@pytest.mark.parametrize(
    "formatted_card",
    [
        "4532015112830366",
        "4532-0151-1283-0366",
        "4532 0151 1283 0366",
        "5425-2334-3010-9903",
        "3782 822463 10005",
        "378282246310005",
    ],
)
def test_scrub_credit_cards_valid(formatted_card: str) -> None:
    text = f"Please charge card {formatted_card} today."
    result = scrub_text(text)

    assert result.scrubbed_text == "Please charge card [REDACTED_CREDIT_CARD] today."
    assert result.redaction_count == 1
    assert result.pii_types_found == ["CREDIT_CARD"]
    assert formatted_card not in result.scrubbed_text
    assert formatted_card not in result.findings[0].model_dump_json()


def test_scrub_credit_card_invalid_luhn_not_scrubbed() -> None:
    bad_card = "4532-0151-1283-0367"
    text = f"Order reference {bad_card} is not a valid card."
    result = scrub_text(text)

    assert result.scrubbed_text == text
    assert result.redaction_count == 0
    assert result.pii_types_found == []
    assert result.findings == []


def test_scrub_card_embedded_in_longer_token_ignored() -> None:
    text = "Tracking ID4532015112830366X and long 1234-5678-9012-3456-7890."
    result = scrub_text(text)
    assert result.scrubbed_text == text
    assert result.redaction_count == 0


@pytest.mark.parametrize(
    ("text", "expected_raw"),
    [
        ("SSN is 123-45-6789.", "123-45-6789"),
        ("SSN is 123 45 6789.", "123 45 6789"),
        ("SSN: 123456789", "123456789"),
        ("My social security number is 456789012", "456789012"),
        ("Social 456789012 on file", "456789012"),
    ],
)
def test_scrub_valid_ssns(text: str, expected_raw: str) -> None:
    result = scrub_text(text)

    assert expected_raw not in result.scrubbed_text
    assert "[REDACTED_SSN]" in result.scrubbed_text
    assert result.redaction_count == 1
    assert result.pii_types_found == ["SSN"]
    assert expected_raw not in result.findings[0].model_dump_json()


@pytest.mark.parametrize(
    "text",
    [
        "Invalid area 000-45-6789.",
        "Invalid area 666-45-6789.",
        "Invalid area 900-45-6789.",
        "Invalid group 123-00-6789.",
        "Invalid serial 123-45-0000.",
        "SSN: 666456789",
    ],
)
def test_scrub_invalid_ssns_not_scrubbed(text: str) -> None:
    result = scrub_text(text)
    assert result.scrubbed_text == text
    assert result.redaction_count == 0


@pytest.mark.parametrize("routing", ["021000021", "121000358", "011000015"])
def test_scrub_valid_routing_numbers(routing: str) -> None:
    text = f"Wire to routing {routing} for settlement."
    result = scrub_text(text)

    assert result.scrubbed_text == "Wire to routing [REDACTED_ROUTING_NUMBER] for settlement."
    assert result.redaction_count == 1
    assert result.pii_types_found == ["ROUTING_NUMBER"]
    assert routing not in result.findings[0].model_dump_json()


def test_scrub_invalid_routing_number_not_scrubbed() -> None:
    text = "Invoice code 021000022 is safe."
    result = scrub_text(text)
    assert result.scrubbed_text == text
    assert result.redaction_count == 0


def test_scrub_mixed_pii_priority_and_no_overlap() -> None:
    text = "Card 4532-0151-1283-0366, SSN: 123456789, routing 021000021, and formatted 456-78-9012."
    result = scrub_text(text)

    assert result.scrubbed_text == (
        "Card [REDACTED_CREDIT_CARD], SSN: [REDACTED_SSN], "
        "routing [REDACTED_ROUTING_NUMBER], and formatted [REDACTED_SSN]."
    )
    assert result.redaction_count == 4
    assert result.pii_types_found == ["CREDIT_CARD", "ROUTING_NUMBER", "SSN"]
    for raw in ("4532-0151-1283-0366", "123456789", "021000021", "456-78-9012"):
        assert raw not in result.scrubbed_text
        assert raw not in result.model_dump_json()


def test_scrub_respects_disabled_config_flags() -> None:
    text = "Card 4532-0151-1283-0366, SSN 123-45-6789, routing 021000021."
    scrubber = PIIScrubber(ScrubberConfig(credit_card=False, ssn=True, routing_number=False))
    result = scrubber.scrub(text)

    assert "4532-0151-1283-0366" in result.scrubbed_text
    assert "021000021" in result.scrubbed_text
    assert "[REDACTED_SSN]" in result.scrubbed_text
    assert result.redaction_count == 1
    assert result.pii_types_found == ["SSN"]
