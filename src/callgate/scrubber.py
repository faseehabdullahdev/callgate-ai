"""Deterministic, checksum-verified PII scrubber for credit cards, SSNs, and ABA routing."""

from __future__ import annotations

import re
import unicodedata
from typing import Literal

from callgate.config import ScrubberConfig
from callgate.models import ScrubFinding, ScrubResult

_PiiType = Literal["SSN", "CREDIT_CARD", "ROUTING_NUMBER"]

_REPLACEMENT_CREDIT_CARD = "[REDACTED_CREDIT_CARD]"
_REPLACEMENT_SSN = "[REDACTED_SSN]"
_REPLACEMENT_ROUTING = "[REDACTED_ROUTING_NUMBER]"

_INVIS = r"[\u200b\u00ad\ufeff]"
_CC_VISIBLE_SEP = r"[ \t\u00a0\u202f\u2010-\u2015-]"
_SSN_WS = r"[\s\u200b\u00ad\ufeff]"

# Disjoint character classes keep matching linear-time (no catastrophic backtracking).
_CREDIT_CARD_RE = re.compile(
    r"(?<![A-Za-z0-9])(?<!\d[-\u2010-\u2015])"
    rf"(?:\d(?:{_INVIS}+|{_INVIS}*{_CC_VISIBLE_SEP}{{1,2}}{_INVIS}*)?){{12,18}}\d"
    r"(?![-\u2010-\u2015]\d)(?![A-Za-z0-9])"
)
_SSN_FORMATTED_RE = re.compile(
    rf"(?<![A-Za-z0-9])(\d{{3}}){_INVIS}*([-\u2010-\u2015 \t\u00a0\u202f]){_INVIS}*"
    rf"(\d{{2}}){_INVIS}*\2{_INVIS}*(\d{{4}})(?![A-Za-z0-9])"
)
_SSN_CONTEXT_RE = re.compile(
    rf"\b(?:ssn|ss#|social{_SSN_WS}+security(?:{_SSN_WS}+(?:number|num|no\.?|#))?|social)"
    rf"(?:{_SSN_WS}+(?:is|number|num|no\.?))?{_SSN_WS}*(?:#{_SSN_WS}*)?(?:[:\-=]{_SSN_WS}*)?"
    rf"((?:\d{_INVIS}*){{8}}\d)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_ROUTING_RE = re.compile(rf"(?<![A-Za-z0-9])((?:\d{_INVIS}*){{8}}\d)(?![A-Za-z0-9])")


def _extract_digits(value: str) -> str:
    """Extract ASCII digits, normalizing Unicode decimal digits (e.g. fullwidth/Arabic-Indic)."""
    digits: list[str] = []
    for ch in value:
        if ch.isascii() and ch.isdigit():
            digits.append(ch)
        elif unicodedata.category(ch) == "Nd":
            digits.append(str(unicodedata.digit(ch)))
    return "".join(digits)


def luhn_check(digits: str) -> bool:
    """Validate a digit-only candidate credit card number (13-19 digits) using Luhn."""
    if (
        not isinstance(digits, str)
        or not digits.isascii()
        or not digits.isdigit()
        or not (13 <= len(digits) <= 19)
    ):
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def is_valid_ssn(digits: str) -> bool:
    """Validate a 9-digit US Social Security Number against SSA allocation rules."""
    if (
        not isinstance(digits, str)
        or not digits.isascii()
        or not digits.isdigit()
        or len(digits) != 9
    ):
        return False

    area = digits[:3]
    group = digits[3:5]
    serial = digits[5:9]

    if area in {"000", "666"} or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def is_valid_routing_number(digits: str) -> bool:
    """Validate a 9-digit US ABA Federal Reserve routing number."""
    if (
        not isinstance(digits, str)
        or not digits.isascii()
        or not digits.isdigit()
        or len(digits) != 9
    ):
        return False

    prefix = int(digits[:2])
    valid_prefix = (
        (1 <= prefix <= 12) or (21 <= prefix <= 32) or (61 <= prefix <= 72) or (prefix == 80)
    )
    if not valid_prefix:
        return False

    d = [ord(ch) - 48 for ch in digits]
    checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return checksum % 10 == 0


def _overlaps(start: int, end: int, accepted: list[ScrubFinding]) -> bool:
    for item in accepted:
        if start < item.end and end > item.start:
            return True
    return False


class PIIScrubber:
    """Deterministic transcript and prompt scrubber with checksum verification."""

    def __init__(self, config: ScrubberConfig | None = None) -> None:
        self.config = config if config is not None else ScrubberConfig()

    def scrub(self, text: str) -> ScrubResult:
        """Scrub enabled PII types in priority order: Credit Card -> SSN -> Routing Number."""
        accepted: list[ScrubFinding] = []

        if self.config.credit_card:
            self._collect_credit_cards(text, accepted)

        if self.config.ssn:
            self._collect_ssns(text, accepted)

        if self.config.routing_number:
            self._collect_routing_numbers(text, accepted)

        if not accepted:
            return ScrubResult(
                scrubbed_text=text,
                redaction_count=0,
                pii_types_found=[],
                findings=[],
            )

        accepted.sort(key=lambda item: (item.start, item.end))

        chunks: list[str] = []
        cursor = 0
        for finding in accepted:
            chunks.append(text[cursor : finding.start])
            chunks.append(finding.replacement)
            cursor = finding.end
        chunks.append(text[cursor:])

        return ScrubResult(
            scrubbed_text="".join(chunks),
            redaction_count=len(accepted),
            pii_types_found=sorted({item.pii_type for item in accepted}),
            findings=accepted,
        )

    def _add_if_clear(
        self,
        accepted: list[ScrubFinding],
        pii_type: _PiiType,
        replacement: str,
        start: int,
        end: int,
    ) -> None:
        if not _overlaps(start, end, accepted):
            accepted.append(
                ScrubFinding(
                    pii_type=pii_type,
                    replacement=replacement,
                    start=start,
                    end=end,
                )
            )

    def _collect_credit_cards(self, text: str, accepted: list[ScrubFinding]) -> None:
        for match in _CREDIT_CARD_RE.finditer(text):
            digits = _extract_digits(match.group(0))
            if luhn_check(digits):
                self._add_if_clear(
                    accepted,
                    "CREDIT_CARD",
                    _REPLACEMENT_CREDIT_CARD,
                    match.start(),
                    match.end(),
                )

    def _collect_ssns(self, text: str, accepted: list[ScrubFinding]) -> None:
        for match in _SSN_FORMATTED_RE.finditer(text):
            digits = _extract_digits(f"{match.group(1)}{match.group(3)}{match.group(4)}")
            if is_valid_ssn(digits):
                self._add_if_clear(
                    accepted,
                    "SSN",
                    _REPLACEMENT_SSN,
                    match.start(),
                    match.end(),
                )

        for match in _SSN_CONTEXT_RE.finditer(text):
            digits = _extract_digits(match.group(1))
            if is_valid_ssn(digits):
                start, end = match.span(1)
                self._add_if_clear(
                    accepted,
                    "SSN",
                    _REPLACEMENT_SSN,
                    start,
                    end,
                )

    def _collect_routing_numbers(self, text: str, accepted: list[ScrubFinding]) -> None:
        for match in _ROUTING_RE.finditer(text):
            digits = _extract_digits(match.group(1))
            if is_valid_routing_number(digits):
                self._add_if_clear(
                    accepted,
                    "ROUTING_NUMBER",
                    _REPLACEMENT_ROUTING,
                    match.start(1),
                    match.end(1),
                )


def scrub_text(text: str, config: ScrubberConfig | None = None) -> ScrubResult:
    """Convenience helper to scrub text using a ``PIIScrubber`` instance."""
    return PIIScrubber(config=config).scrub(text)
