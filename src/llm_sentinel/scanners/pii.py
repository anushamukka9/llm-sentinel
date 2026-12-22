"""PII scanner.

Detects common personally identifying information: email addresses, phone
numbers, US Social Security numbers, Canadian Social Insurance numbers,
credit card numbers, IBANs (international bank account numbers), and
Indian Aadhaar numbers. Card
numbers are validated with the Luhn check so random 16-digit strings do
not flag, SSNs are validated against the Social Security Administration's
structural rules so combinations the SSA never issues do not flag either,
SINs are validated with the same Luhn check plus the one structural rule
that is not in dispute (the 8 series is never assigned to individuals),
IBANs are validated with the mod-97 checksum plus the per-country
length table, so an IBAN-shaped string with a bad checksum or a wrong
length stays quiet, and Aadhaar numbers are validated with the Verhoeff
checksum UIDAI builds into every number plus its first-digit rule
(an Aadhaar number never starts with 0 or 1), so a 12-digit string
that fails either check stays quiet.

Limitations, stated plainly:
- Coverage is deliberately narrow (email, phone, SSN, SIN, card, IBAN,
  Aadhaar). Names,
  addresses, dates of birth, and passport numbers are not covered. This
  is not a general PII solution.
- The IBAN length table covers the countries listed in ``IBAN_LENGTHS``;
  a valid IBAN from a country outside that table will not flag. IBANs
  are matched in their usual uppercase form or lowercase; mixed-case
  renderings are not matched.
- IBANs may be written contiguous, or grouped with spaces, hyphens,
  or dots (GB29 NWBK 6016 1331 9268 19, GB29-NWBK-6016-1331-9268-19,
  GB29.NWBK.6016.1331.9268.19); all four forms are checked, and the
  separators may be mixed in one IBAN. The mod-97 and length checks
  still decide what flags, so a dotted string that merely looks
  IBAN-shaped stays quiet.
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
- SINs follow the same written-form rule: groups of three separated by
  hyphens, dots, or spaces (046 454 286 is the example the Government
  of Canada itself publishes). Nine bare digits are not flagged, for
  the same reason as SSNs. The first-digit check excludes only the 8
  series: references disagree about the 0 series, and the government's
  own published example starts with 0, so a 0-series candidate is left
  to the Luhn check instead of being excluded on a disputed rule.
- Aadhaar numbers are matched only in their grouped written form
  (three groups of four digits separated by spaces, hyphens, or dots,
  separators may be mixed). Twelve bare digits are not flagged: order
  numbers, tracking numbers, and plenty of other IDs share that shape,
  and flagging all of them would bury the real findings. That is the
  same written-form rule SSNs and SINs follow.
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
# SINs are written in three groups of three. The separator is required
# for the same reason as SSNs: nine bare digits are far too common in
# other IDs. The grouping differs from the SSN's 3-2-4, so the two
# patterns never compete for the same string.
_SIN = re.compile(r"(?<!\d)\d{3}[ .-]\d{3}[ .-]\d{3}(?!\d)")
_SIN_SEPARATORS = re.compile(r"[ .-]")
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

# IBANs: two-letter country code, two check digits, then the BBAN.
# Written either as one run or in groups of four separated by spaces,
# hyphens, or dots. Hyphen-grouped IBANs sailed through when only
# spaces counted, and dot-grouped ones did the same, the same
# written-form gap the card, SSN, and SIN patterns closed earlier.
# The separator sits before each group, never after the last one, so
# a trailing separator (a sentence period after a dotted IBAN, say)
# is not eaten into the span.
# The candidate pattern is generous on purpose; iban_valid does the
# real work (per-country length plus the mod-97 checksum), the same
# arrangement as cards (generous candidate, Luhn decides).
_IBAN_CANDIDATE = re.compile(
    r"\b[A-Za-z]{2}\d{2}(?:[ .-]?[A-Za-z0-9]{4}){1,7}(?:[ .-]?[A-Za-z0-9]{1,3})?\b"
)
_IBAN_SEPARATORS = re.compile(r"[ .-]")

# Aadhaar numbers are 12 digits, written in three groups of four. The
# separator is required, for the same reason as SSNs and SINs: twelve
# bare digits are far too common in other IDs. The candidate pattern
# is generous; aadhaar_valid does the real work (the Verhoeff
# checksum plus the first-digit rule), the same arrangement as cards.
_AADHAAR = re.compile(r"(?<!\d)\d{4}[ .-]\d{4}[ .-]\d{4}(?!\d)")
_AADHAAR_SEPARATORS = re.compile(r"[ .-]")

# Verhoeff checksum tables (multiplication, permutation, inverse).
# UIDAI chose Verhoeff over Luhn for Aadhaar because it catches every
# single-digit error and every adjacent transposition, where Luhn
# misses some transpositions.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

# Total IBAN length per country code, for the countries whose IBANs
# show up most often in prompts and documents. A country outside this
# table is not checked, and that limit is stated in the docstring.
IBAN_LENGTHS: dict[str, int] = {
    "AD": 24,
    "AE": 23,
    "AL": 28,
    "AT": 20,
    "BA": 20,
    "BE": 16,
    "BG": 22,
    "CH": 21,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "EE": 20,
    "ES": 24,
    "FI": 18,
    "FR": 27,
    "GB": 22,
    "GR": 27,
    "HR": 21,
    "HU": 28,
    "IE": 19,
    "IL": 23,
    "IS": 26,
    "IT": 27,
    "KZ": 20,
    "LB": 32,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "MC": 27,
    "MD": 24,
    "ME": 25,
    "MT": 31,
    "NL": 18,
    "NO": 15,
    "PK": 24,
    "PL": 28,
    "PS": 29,
    "PT": 25,
    "QA": 29,
    "RO": 24,
    "RS": 22,
    "SA": 24,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
    "TN": 24,
    "TR": 26,
    "VG": 24,
    "XK": 20,
}


def iban_valid(iban: str) -> bool:
    """True when an IBAN passes its length and mod-97 checks.

    Accepts the space-grouped form (``GB29 NWBK 6016 1331 9268 19``),
    the hyphen-grouped form (``GB29-NWBK-6016-1331-9268-19``), the
    dot-grouped form (``GB29.NWBK.6016.1331.9268.19``), the
    contiguous form, and either case. The country code must be in
    ``IBAN_LENGTHS`` and the total length must match that country.
    The checksum follows ISO 13616: move the first four characters
    to the end, expand letters to numbers (A is 10, Z is 35), and
    the result mod 97 must be 1. This is a shape check, not proof
    the account exists.
    """
    compact = _IBAN_SEPARATORS.sub("", iban).upper()
    if len(compact) < 5 or not compact[:2].isalpha() or not compact[2:4].isdigit():
        return False
    if IBAN_LENGTHS.get(compact[:2]) != len(compact):
        return False
    if not compact.isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(ch if ch.isdigit() else str(ord(ch) - 55) for ch in rearranged)
    remainder = 0
    for i in range(0, len(digits), 7):
        remainder = int(str(remainder) + digits[i : i + 7]) % 97
    return remainder == 1


def aadhaar_valid(aadhaar: str) -> bool:
    """True when an Aadhaar number passes its structural and Verhoeff checks.

    Accepts the spaced, hyphen-grouped, or dot-grouped form
    (``2345 6789 0124``, ``2345-6789-0124``, ``2345.6789.0124``) or
    twelve bare digits. Two checks decide: the first digit must be
    2-9 (UIDAI never issues a number starting with 0 or 1), and the
    twelfth digit is a Verhoeff check digit over the first eleven,
    so a one-digit typo or an adjacent transposition stays quiet.
    This is a shape check, not an issuance check: a passing number
    may never have been issued.
    """
    digits = _AADHAAR_SEPARATORS.sub("", aadhaar)
    if len(digits) != 12 or not digits.isdigit():
        return False
    if digits[0] in "01":
        return False
    check = 0
    for i, ch in enumerate(reversed(digits)):
        check = _VERHOEFF_D[check][_VERHOEFF_P[i % 8][ord(ch) - 48]]
    return check == 0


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


def sin_valid(sin: str) -> bool:
    """True when a Canadian SIN passes its structural and Luhn checks.

    Accepts the spaced, dashed, or dotted form (``046 454 286``,
    ``046-454-286``, ``046.454.286``) or nine bare digits. The ninth
    digit is a Luhn check digit, the same checksum the card check
    uses, so a one-digit typo stays quiet. Two structural rules sit
    on top: the 8 series is never assigned to individuals (it is
    reserved for Canada Revenue Agency business numbers), and a
    repeated-digit placeholder like 000 000 000 is not a SIN even
    though it passes Luhn. The 0 series is deliberately not excluded:
    references disagree about it, and the Government of Canada's own
    published validation example (046 454 286) starts with 0. This is
    a shape check, not an issuance check: a passing number may never
    have been issued.
    """
    digits = _SIN_SEPARATORS.sub("", sin)
    if len(digits) != 9 or not digits.isdigit():
        return False
    if digits[0] == "8" or len(set(digits)) == 1:
        return False
    return luhn_valid(digits)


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
    """Flags emails, phone numbers, SSNs, SINs, cards, IBANs, and Aadhaar numbers."""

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
        for match in find_all(_SIN, text):
            if sin_valid(match.group()):
                findings.append(
                    make_finding(self.name, match, 0.95, "Canadian Social Insurance number")
                )
        for match in find_all(_CARD_CANDIDATE, text):
            digits = _CARD_SEPARATORS.sub("", match.group())
            if not digits.isdigit() or not 13 <= len(digits) <= 19:
                continue
            if luhn_valid(digits):
                findings.append(
                    make_finding(self.name, match, 0.9, "Credit card number (Luhn-valid)")
                )
        for match in find_all(_IBAN_CANDIDATE, text):
            if iban_valid(match.group()):
                findings.append(
                    make_finding(self.name, match, 0.95, "IBAN (mod-97-valid bank account number)")
                )
        for match in find_all(_AADHAAR, text):
            if aadhaar_valid(match.group()):
                findings.append(
                    make_finding(
                        self.name, match, 0.95, "Aadhaar number (Verhoeff-valid Indian ID number)"
                    )
                )
        return findings
