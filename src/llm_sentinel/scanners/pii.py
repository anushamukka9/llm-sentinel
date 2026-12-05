"""PII scanner.

Detects common personally identifying information: email addresses, phone
numbers, US Social Security numbers, and credit card numbers. Card numbers
are validated with the Luhn check so random 16-digit strings do not flag,
and SSNs are validated against the Social Security Administration's
structural rules so combinations the SSA never issues do not flag either.

Limitations, stated plainly:
- Coverage is deliberately narrow (email, phone, SSN, card). Names,
  addresses, dates of birth, passport numbers, and non-US identifiers are
  not covered. This is not a general PII solution.
- Phone detection is US-centric and heuristic; it will flag some
  non-phone number sequences and miss international formats.
- The Luhn check removes most false positives on card numbers, but a
  Luhn-valid number is not proof it is a real card.
- Card numbers may be written contiguous, or grouped with spaces,
  hyphens, or dots; all four forms are checked. A long dotted digit
  string that is not a card (a build identifier, say) will still flag
  on the rare occasions it happens to pass Luhn.
- The SSN check is structural only: it rejects area numbers 000, 666,
  and 900-999, group number 00, and serial number 0000, because the SSA
  never issues those. A structurally valid SSN is not proof the number
  was issued, or that it belongs to the person in the text.
- SSNs may be written with hyphens, dots, or spaces between the groups
  (123-45-6789, 123.45.6789, 123 45 6789); all three forms are checked.
  Nine bare digits with no separators are not flagged: order numbers,
  account numbers, and plenty of other IDs share that shape, and
  flagging all of them would bury the real findings.
- Context is ignored: "my email is X" and "contact support@example.com"
  both flag. Decide in your policy whether that is acceptable.
"""

from __future__ import annotations

import re

from ..core import Finding, Scanner
from .base import find_all, make_finding

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\d)")
# The separator is required. People write SSNs dotted or spaced as
# often as dashed, and those forms sailed through when only hyphens
# counted. Bare nine digit strings stay out on purpose: too many other
# IDs share that shape. The structural check in ssn_valid decides what
# flags, so a dotted date-like or version-like string with a never
# issued combination stays quiet.
_SSN = re.compile(r"(?<!\d)\d{3}[ .-]\d{2}[ .-]\d{4}(?!\d)")
_SSN_SEPARATORS = re.compile(r"[ .-]")
# A candidate must end on a digit. Writing this as (?:\d[ .-]?){13,19}
# lets the last repetition eat a trailing separator, so a card followed
# by a space matched that space too: the finding span was one character
# too long and redaction swallowed the space before the next word.
# Dots are a separator too: people write cards as 4111.1111.1111.1111,
# and that form sailed through when only spaces and hyphens counted.
# The 13 digit floor keeps dotted quads like IP addresses (12 digits
# at most) and most version strings out, and the Luhn check below
# still decides: a dotted digit string that fails Luhn stays quiet.
_CARD_CANDIDATE = re.compile(r"(?<!\d)\d(?:[ .-]?\d){12,18}(?!\d)")
_CARD_SEPARATORS = re.compile(r"[ .-]")


def ssn_valid(ssn: str) -> bool:
    """True when an SSN passes the SSA structural validity rules.

    Accepts the dashed, dotted, or spaced form (``123-45-6789``,
    ``123.45.6789``, ``123 45 6789``) or nine bare digits.
    The SSA never issues an area number (first three digits) of 000,
    666, or 900-999, a group number (middle two) of 00, or a serial
    number (last four) of 0000, so any candidate with one of those
    cannot be a real SSN. This is a shape check, not an issuance
    check: plenty of structurally valid numbers were never issued.
    """
    digits = _SSN_SEPARATORS.sub("", ssn)
    if len(digits) != 9 or not digits.isdigit():
        return False
    area, group, serial = int(digits[:3]), int(digits[3:5]), int(digits[5:])
    return area not in (0, 666) and area < 900 and group != 0 and serial != 0


def luhn_valid(digits: str) -> bool:
    """True when the digit string passes the Luhn checksum."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


class PIIScanner(Scanner):
    """Flags email addresses, phone numbers, SSNs, and card numbers."""

    name = "pii"

    def scan(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for match in find_all(_EMAIL, text):
            findings.append(make_finding(self.name, match, 0.9, "Email address"))
        for match in find_all(_PHONE, text):
            findings.append(make_finding(self.name, match, 0.7, "Possible phone number"))
        for match in find_all(_SSN, text):
            if ssn_valid(match.group()):
                findings.append(make_finding(self.name, match, 0.95, "US Social Security number"))
        for match in find_all(_CARD_CANDIDATE, text):
            digits = _CARD_SEPARATORS.sub("", match.group())
            if not digits.isdigit() or not 13 <= len(digits) <= 19:
                continue
            if luhn_valid(digits):
                findings.append(
                    make_finding(self.name, match, 0.9, "Credit card number (Luhn-valid)")
                )
        return findings
