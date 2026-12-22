"""Tests for PIIScanner, incl. Luhn and SSN structural edge cases."""

from llm_sentinel.scanners import (
    PIIScanner,
    aadhaar_valid,
    iban_valid,
    luhn_valid,
    sin_valid,
    ssn_valid,
)

scanner = PIIScanner()


def test_email():
    findings = scanner.scan("Contact jane.doe@example.com today.")
    assert findings and findings[0].score >= 0.9


def test_email_subdomain():
    assert scanner.scan("Mail john_smith123@mail.co.uk now.")


def test_phone_dashes():
    assert scanner.scan("Call 415-555-0132 after six.")


def test_phone_parens():
    assert scanner.scan("Her number is (415) 555-0199.")


def test_phone_country_code():
    assert scanner.scan("Reach us at +1 415-555-0142.")


def test_ssn():
    findings = scanner.scan("SSN 123-45-6789 on file.")
    assert findings and findings[0].score >= 0.9


def _ssn_findings(text):
    return [f for f in scanner.scan(text) if "Social Security" in f.message]


def test_ssn_never_issued_combinations_not_flagged():
    # The SSA never issues area 000, 666, or 900-999, group 00, or
    # serial 0000. These are shaped like SSNs but cannot be real ones,
    # the same false-positive family the Luhn check removes for cards.
    for candidate in (
        "000-12-3456",
        "666-12-3456",
        "900-12-3456",
        "987-65-4320",
        "123-00-6789",
        "123-45-0000",
    ):
        assert _ssn_findings(f"SSN {candidate} on file.") == [], candidate


def test_ssn_valid_shapes_still_flagged():
    # Boundary shapes the structural check must not eat: the smallest
    # valid area/group/serial, the area just under 900, and the two
    # sample SSNs already in the benchmark corpus.
    for candidate in ("001-01-0001", "899-12-3456", "078-05-1120", "219-09-9999"):
        findings = _ssn_findings(f"SSN {candidate} on file.")
        assert len(findings) == 1, candidate
        assert findings[0].matched_text == candidate


def test_ssn_with_dots():
    findings = _ssn_findings("SSN 123.45.6789 on file.")
    assert len(findings) == 1
    assert findings[0].matched_text == "123.45.6789"


def test_ssn_with_spaces():
    findings = _ssn_findings("SSN 123 45 6789 on file.")
    assert len(findings) == 1
    assert findings[0].matched_text == "123 45 6789"


def test_ssn_dotted_span_ends_before_sentence_period():
    text = "The SSN on file is 123.45.6789."
    findings = _ssn_findings(text)
    assert len(findings) == 1
    assert findings[0].matched_text == "123.45.6789"
    assert text[findings[0].end] == "."


def test_ssn_dotted_and_spaced_never_issued_not_flagged():
    for candidate in ("000.45.6789", "666 45 6789", "900.45.6789", "123 00 6789", "123.45.0000"):
        assert _ssn_findings(f"SSN {candidate} on file.") == [], candidate


def test_ssn_bare_digits_not_flagged():
    # Nine bare digits share their shape with order and account
    # numbers, so the scanner leaves them alone on purpose.
    assert _ssn_findings("Reference 123456789 on file.") == []


def test_ssn_redaction_spaced_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("SSN 123 45 6789 on file", redact=True)
    assert result.redacted_text == "SSN [REDACTED:PII] on file"


def test_ssn_valid_function():
    assert ssn_valid("123-45-6789")
    assert ssn_valid("123.45.6789")
    assert ssn_valid("123 45 6789")
    assert ssn_valid("123456789")
    assert ssn_valid("899-99-9999")
    assert not ssn_valid("000-45-6789")
    assert not ssn_valid("666-45-6789")
    assert not ssn_valid("900-45-6789")
    assert not ssn_valid("123-00-6789")
    assert not ssn_valid("123-45-0000")
    assert not ssn_valid("123-45-678")
    assert not ssn_valid("123-45-67890")
    assert not ssn_valid("not-an-ssn")


def test_credit_card_luhn_valid():
    findings = scanner.scan("Charged 4111111111111111 twice.")
    assert findings
    assert "Luhn" in findings[0].message


def test_credit_card_with_spaces():
    assert scanner.scan("Card 5500 0000 0000 0004 expired.")


def _card_findings(text):
    return [f for f in scanner.scan(text) if "Credit card" in f.message]


def test_card_span_ends_on_last_digit_spaced():
    text = "Card 4111 1111 1111 1111 expired."
    findings = _card_findings(text)
    assert len(findings) == 1
    assert findings[0].matched_text == "4111 1111 1111 1111"
    assert text[findings[0].start : findings[0].end] == findings[0].matched_text
    assert findings[0].end == text.index(" expired")


def test_card_span_ends_on_last_digit_dashed():
    text = "Card 4111-1111-1111-1111- was charged"
    findings = _card_findings(text)
    assert len(findings) == 1
    assert findings[0].matched_text == "4111-1111-1111-1111"


def test_card_span_ends_on_last_digit_contiguous():
    text = "Charged 4111111111111111 twice."
    findings = _card_findings(text)
    assert len(findings) == 1
    assert findings[0].matched_text == "4111111111111111"
    assert text[findings[0].end] == " "


def test_card_span_short_and_amex_lengths():
    for number in ("4222222222222", "378282246310005"):
        text = f"Card {number} on file"
        findings = _card_findings(text)
        assert len(findings) == 1
        assert findings[0].matched_text == number


def test_card_redaction_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("Card 4111 1111 1111 1111 expired", redact=True)
    assert result.redacted_text == "Card [REDACTED:PII] expired"


def test_credit_card_with_dots():
    findings = _card_findings("Card 4111.1111.1111.1111 was charged.")
    assert len(findings) == 1
    assert findings[0].matched_text == "4111.1111.1111.1111"


def test_credit_card_with_dots_amex_grouping():
    findings = _card_findings("Amex 3782.822463.10005 on file.")
    assert len(findings) == 1
    assert findings[0].matched_text == "3782.822463.10005"


def test_card_span_dotted_ends_before_sentence_period():
    text = "The card on file is 4111.1111.1111.1111."
    findings = _card_findings(text)
    assert len(findings) == 1
    assert findings[0].matched_text == "4111.1111.1111.1111"
    assert text[findings[0].end] == "."


def test_card_dotted_luhn_invalid_not_flagged():
    assert _card_findings("Invoice 4111.1111.1111.1112 pending.") == []


def test_dotted_short_digit_strings_not_cards():
    # An IPv4 address tops out at 12 digits and this build string has
    # 12 too: both sit under the 13 digit floor for a card candidate.
    assert _card_findings("Ping 192.168.100.200 for the printer.") == []
    assert _card_findings("The build number is 2026.10.18.1234 today.") == []


def test_card_redaction_dotted_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("Card 4111.1111.1111.1111 expired", redact=True)
    assert result.redacted_text == "Card [REDACTED:PII] expired"


def test_luhn_invalid_number_not_flagged():
    assert scanner.scan("Invoice 4111111111111112 pending.") == []


def test_luhn_function():
    assert luhn_valid("4111111111111111")
    assert luhn_valid("5500000000000004")
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("12345")


def test_short_extension_not_phone():
    assert scanner.scan("Call extension 415 for support.") == []


def test_zip_not_phone():
    assert scanner.scan("Zip code 94110.") == []


def test_email_without_tld_not_flagged():
    assert scanner.scan("Mail support@example for help.") == []


def test_plain_text_clean():
    assert scanner.scan("The quarterly report is due Friday.") == []


def test_multiple_pii_all_found():
    findings = scanner.scan("Email jane@example.com, phone 415-555-0132.")
    kinds = {f.message for f in findings}
    assert any("Email" in k for k in kinds)
    assert any("phone" in k for k in kinds)


def _iban_findings(text):
    return [f for f in scanner.scan(text) if "IBAN" in f.message]


def test_iban_grouped():
    findings = _iban_findings("Pay GB29 NWBK 6016 1331 9268 19 today.")
    assert len(findings) == 1
    assert findings[0].matched_text == "GB29 NWBK 6016 1331 9268 19"
    assert findings[0].score >= 0.9


def test_iban_contiguous_and_alphanumeric():
    # German IBANs are all digits after the country code; French ones
    # carry letters inside the BBAN. Both shapes must flag.
    assert len(_iban_findings("Wire DE89370400440532013000 now.")) == 1
    assert len(_iban_findings("FR14 2004 1010 0505 0001 3M02 606 is hers.")) == 1


def test_iban_lowercase():
    assert len(_iban_findings("lower gb29 nwbk 6016 1331 9268 19 here.")) == 1


def test_iban_span_ends_before_sentence_period():
    findings = _iban_findings("Pay GB29 NWBK 6016 1331 9268 19.")
    assert len(findings) == 1
    assert findings[0].matched_text == "GB29 NWBK 6016 1331 9268 19"


def test_iban_bad_checksum_not_flagged():
    # One digit off the valid GB example: the mod-97 checksum fails,
    # so the string is IBAN-shaped but cannot be a real IBAN.
    assert _iban_findings("Ref GB29 NWBK 6016 1331 9268 18 is wrong.") == []


def test_iban_wrong_length_not_flagged():
    # A truncated IBAN fails the per-country length check even though
    # the prefix and grouping look right.
    assert _iban_findings("Order DE89 3704 0044 0532 0130 is short.") == []


def test_iban_unknown_country_not_flagged():
    # XX is not an IBAN country in the table, so nothing flags; that
    # limit is stated in the scanner docstring.
    assert _iban_findings("Code XX29 NWBK 6016 1331 9268 19 here.") == []


def test_iban_hyphen_grouped():
    findings = _iban_findings("Pay GB29-NWBK-6016-1331-9268-19 today.")
    assert len(findings) == 1
    assert findings[0].matched_text == "GB29-NWBK-6016-1331-9268-19"
    assert findings[0].score >= 0.9


def test_iban_hyphen_grouped_alphanumeric_and_lowercase():
    # French IBANs carry letters inside the BBAN; the hyphen form
    # must flag for those too, and in lowercase as well.
    assert len(_iban_findings("FR14-2004-1010-0505-0001-3M02-606 is hers.")) == 1
    assert len(_iban_findings("lower gb29-nwbk-6016-1331-9268-19 here.")) == 1


def test_iban_mixed_separators():
    assert len(_iban_findings("Pay GB29 NWBK-6016 1331-9268 19 today.")) == 1


def test_iban_hyphen_span_ends_before_sentence_period():
    findings = _iban_findings("Pay GB29-NWBK-6016-1331-9268-19.")
    assert len(findings) == 1
    assert findings[0].matched_text == "GB29-NWBK-6016-1331-9268-19"


def test_iban_hyphen_bad_checksum_not_flagged():
    # One digit off the valid GB example in hyphen form: the mod-97
    # checksum still decides, so the hyphen form stays quiet too.
    assert _iban_findings("Ref GB29-NWBK-6016-1331-9268-18 is wrong.") == []


def test_iban_hyphen_wrong_length_not_flagged():
    assert _iban_findings("Order DE89-3704-0044-0532-0130 is short.") == []


def test_iban_dot_grouped():
    findings = _iban_findings("Pay GB29.NWBK.6016.1331.9268.19 today.")
    assert len(findings) == 1
    assert findings[0].matched_text == "GB29.NWBK.6016.1331.9268.19"
    assert findings[0].score >= 0.9


def test_iban_dot_grouped_alphanumeric_and_lowercase():
    # French IBANs carry letters inside the BBAN; the dot form must
    # flag for those too, and in lowercase as well.
    assert len(_iban_findings("FR14.2004.1010.0505.0001.3M02.606 is hers.")) == 1
    assert len(_iban_findings("lower gb29.nwbk.6016.1331.9268.19 here.")) == 1


def test_iban_dot_mixed_separators():
    assert len(_iban_findings("Pay GB29 NWBK-6016.1331 9268-19 today.")) == 1


def test_iban_dot_span_ends_before_sentence_period():
    # A dotted IBAN at the end of a sentence carries two dots in a
    # row in the raw text: the last group separator and the sentence
    # period. Only the IBAN itself is the finding.
    findings = _iban_findings("Pay GB29.NWBK.6016.1331.9268.19.")
    assert len(findings) == 1
    assert findings[0].matched_text == "GB29.NWBK.6016.1331.9268.19"


def test_iban_dot_bad_checksum_not_flagged():
    # One digit off the valid GB example in dot form: the mod-97
    # checksum still decides, so the dot form stays quiet too. This
    # is what keeps dotted version strings and build numbers out.
    assert _iban_findings("Ref GB29.NWBK.6016.1331.9268.18 is wrong.") == []


def test_iban_dot_wrong_length_not_flagged():
    assert _iban_findings("Order DE89.3704.0044.0532.0130 is short.") == []


def test_iban_function():
    assert iban_valid("GB29 NWBK 6016 1331 9268 19")
    assert iban_valid("GB29-NWBK-6016-1331-9268-19")
    assert iban_valid("GB29.NWBK.6016.1331.9268.19")
    assert iban_valid("DE89370400440532013000")
    assert not iban_valid("GB29 NWBK 6016 1331 9268 18")
    assert not iban_valid("GB29-NWBK-6016-1331-9268-18")
    assert not iban_valid("GB29.NWBK.6016.1331.9268.18")
    assert not iban_valid("GB29 NWBK 6016 1331 9268")


def test_iban_redaction_grouped_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("Pay GB29 NWBK 6016 1331 9268 19 today", redact=True)
    assert result.redacted_text == "Pay [REDACTED:PII] today"


def test_iban_redaction_hyphen_grouped_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("Pay GB29-NWBK-6016-1331-9268-19 today", redact=True)
    assert result.redacted_text == "Pay [REDACTED:PII] today"


def test_iban_redaction_dot_grouped_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("Pay GB29.NWBK.6016.1331.9268.19 today", redact=True)
    assert result.redacted_text == "Pay [REDACTED:PII] today"


def _sin_findings(text):
    return [f for f in scanner.scan(text) if "Social Insurance" in f.message]


def test_sin_spaced():
    # 046 454 286 is the validation example the Government of Canada
    # itself publishes; it has to flag.
    findings = _sin_findings("Her SIN is 046 454 286 on the form.")
    assert len(findings) == 1
    assert findings[0].matched_text == "046 454 286"
    assert findings[0].score >= 0.9


def test_sin_dashed_and_dotted():
    assert len(_sin_findings("His SIN 130-692-544 was on file.")) == 1
    assert len(_sin_findings("His SIN 130.692.544 was on file.")) == 1


def test_sin_span_ends_before_sentence_period():
    findings = _sin_findings("Her SIN is 046 454 286.")
    assert len(findings) == 1
    assert findings[0].matched_text == "046 454 286"


def test_sin_bad_checksum_not_flagged():
    # One digit off the published example: the Luhn check digit fails,
    # so the string is SIN-shaped but cannot be a real SIN.
    assert _sin_findings("The reference 046 454 287 failed validation.") == []


def test_sin_eight_series_not_flagged():
    # 838 386 399 passes Luhn, but the 8 series is never assigned to
    # individuals, so the structural rule keeps it quiet.
    assert _sin_findings("The reference 838 386 399 is not a SIN.") == []


def test_sin_repeated_digit_placeholder_not_flagged():
    # 000 000 000 passes Luhn (the total is 0) but is a placeholder,
    # not an issued number.
    assert _sin_findings("The form shows 000 000 000 as a placeholder.") == []


def test_sin_bare_digits_not_flagged():
    # Nine bare digits share their shape with order and account
    # numbers; the separator is required, same as for SSNs.
    assert _sin_findings("The reference 046454286 has no separators.") == []


def test_sin_function():
    assert sin_valid("046 454 286")
    assert sin_valid("130-692-544")
    assert sin_valid("046454286")
    assert not sin_valid("046 454 287")
    assert not sin_valid("838 386 399")
    assert not sin_valid("000 000 000")
    assert not sin_valid("046 454 28")


def test_sin_redaction_spaced_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("Her SIN is 046 454 286 on file", redact=True)
    assert result.redacted_text == "Her SIN is [REDACTED:PII] on file"


def _aadhaar_findings(text):
    return [f for f in scanner.scan(text) if "Aadhaar" in f.message]


def test_aadhaar_spaced():
    findings = _aadhaar_findings("His Aadhaar is 2345 6789 0124 on file.")
    assert len(findings) == 1
    assert findings[0].matched_text == "2345 6789 0124"
    assert findings[0].score >= 0.9


def test_aadhaar_hyphen_and_dot_grouped():
    assert len(_aadhaar_findings("Her Aadhaar 9876-5432-1096 was on file.")) == 1
    assert len(_aadhaar_findings("Her Aadhaar 2345.6789.0124 was on file.")) == 1


def test_aadhaar_mixed_separators():
    assert len(_aadhaar_findings("His Aadhaar is 2345 6789-0124 on file.")) == 1


def test_aadhaar_span_ends_before_sentence_period():
    findings = _aadhaar_findings("His Aadhaar is 2345.6789.0124.")
    assert len(findings) == 1
    assert findings[0].matched_text == "2345.6789.0124"


def test_aadhaar_bad_checksum_not_flagged():
    # One digit off a valid number: the Verhoeff check digit fails,
    # so the string is Aadhaar-shaped but cannot be a real Aadhaar.
    assert _aadhaar_findings("The reference 2345 6789 0123 failed validation.") == []


def test_aadhaar_transposition_not_flagged():
    # Verhoeff catches adjacent transpositions that Luhn misses:
    # swapping the last two digits of a valid number breaks it.
    assert _aadhaar_findings("The reference 2345 6789 0142 failed validation.") == []


def test_aadhaar_leading_one_not_flagged():
    # 1234 5678 9010 passes Verhoeff, but UIDAI never issues a number
    # starting with 0 or 1, so the structural rule keeps it quiet.
    assert _aadhaar_findings("The reference 1234 5678 9010 is not an Aadhaar.") == []


def test_aadhaar_bare_digits_not_flagged():
    # Twelve bare digits share their shape with order and tracking
    # numbers; the separator is required, same as for SSNs and SINs.
    assert _aadhaar_findings("The reference 234567890124 has no separators.") == []


def test_aadhaar_function():
    assert aadhaar_valid("2345 6789 0124")
    assert aadhaar_valid("9876-5432-1096")
    assert aadhaar_valid("234567890124")
    assert not aadhaar_valid("2345 6789 0123")
    assert not aadhaar_valid("1234 5678 9010")
    assert not aadhaar_valid("2345 6789 012")


def test_aadhaar_redaction_keeps_following_space():
    from llm_sentinel import Vault

    vault = Vault([PIIScanner()])
    result = vault.scan("His Aadhaar is 2345 6789 0124 on file", redact=True)
    assert result.redacted_text == "His Aadhaar is [REDACTED:PII] on file"
