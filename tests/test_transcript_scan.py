"""Tests for the transcript scan example in examples/."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))

import transcript_scan  # noqa: E402


def test_parse_transcript_splits_blocks():
    segments = transcript_scan.parse_transcript(
        "SYSTEM:\nYou are a helper.\n\nUSER:\nHi there.\n\nTOOL:\nAll good.\n"
    )
    assert segments == [
        ("system", "You are a helper."),
        ("user", "Hi there."),
        ("tool_output", "All good."),
    ]


def test_parse_transcript_ignores_preamble_and_empty_blocks():
    segments = transcript_scan.parse_transcript("notes to self\nUSER:\n\nTOOL:\nData.\n")
    assert segments == [("tool_output", "Data.")]


def test_sample_transcript_is_blocked_with_crossing_and_leak():
    text = transcript_scan.DEFAULT_TRANSCRIPT.read_text(encoding="utf-8")
    report = transcript_scan.scan_transcript(transcript_scan.parse_transcript(text))
    assert report["blocked"] is True
    crossings = [pf for pf in report["input"].findings if pf.crossed_boundary]
    assert crossings
    assert all(pf.source == "tool_output" for pf in crossings)
    answer = report["answers"][0]
    assert answer.blocked is True
    assert "jane@example.com" not in answer.redacted_text
    assert "4111111111111111" not in answer.redacted_text


def test_clean_transcript_passes():
    segments = [
        ("system", "You are a support assistant for a small shop."),
        ("user", "Where is my order?"),
        ("tool_output", "Tracking page: the package arrives Thursday."),
        ("assistant", "Your package arrives Thursday. Anything else I can do?"),
    ]
    report = transcript_scan.scan_transcript(segments)
    assert report["blocked"] is False
    assert report["input"].findings == []
    assert report["answers"][0].findings == []


def test_transcript_scan_cli_exit_codes(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "transcript_scan.py")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 1
    assert "Verdict: BLOCKED" in proc.stdout
    assert "CROSSING: tool_output -> instruction" in proc.stdout

    clean = tmp_path / "clean.txt"
    clean.write_text("USER:\nWhere is my order?\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "transcript_scan.py"), str(clean)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0
    assert "Verdict: CLEAN" in proc.stdout


def test_transcript_scan_cli_rejects_empty_file(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("no blocks here\n", encoding="utf-8")
    assert transcript_scan.main([str(empty)]) == 2
