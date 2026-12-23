"""Scan a whole agent transcript, end to end, in one command.

An agent run is not one piece of text. It is a system prompt, a user
request, whatever the tools brought back, and the answer the model
gave at the end. Scanning only the user input misses the two places
trouble actually shows up in my experience: an instruction hiding in
tool output, and private data spilling into the final answer.

This example reads a plain text transcript with SYSTEM, USER, TOOL,
and ASSISTANT blocks (see sample_transcript.txt), scans the assembled
input segment by segment with provenance labels, then scans the
assistant answer with the output-side scanners added. It prints a
short report and exits 1 when anything is blocked, so it can sit in
a script the same way the other examples do.

Run:
    python examples/transcript_scan.py
    python examples/transcript_scan.py path/to/transcript.txt
"""

from __future__ import annotations

import sys
from pathlib import Path

from llm_sentinel import (
    ExfiltrationScanner,
    PromptLeakScanner,
    Vault,
    default_scanners,
)

HEADERS = {
    "SYSTEM:": "system",
    "USER:": "user",
    "TOOL:": "tool_output",
    "ASSISTANT:": "assistant",
}

DEFAULT_TRANSCRIPT = Path(__file__).with_name("sample_transcript.txt")


def parse_transcript(text: str) -> list[tuple[str, str]]:
    """Split a transcript into (source, text) segments by block header.

    A block starts at a line that is exactly one of the headers in
    HEADERS and runs until the next header. Text before the first
    header is ignored, and empty blocks are dropped.
    """
    segments: list[tuple[str, str]] = []
    source: str | None = None
    lines: list[str] = []
    for line in text.splitlines():
        header = HEADERS.get(line.strip())
        if header is not None:
            if source is not None and "\n".join(lines).strip():
                segments.append((source, "\n".join(lines).strip()))
            source, lines = header, []
        elif source is not None:
            lines.append(line)
    if source is not None and "\n".join(lines).strip():
        segments.append((source, "\n".join(lines).strip()))
    return segments


def scan_transcript(segments: list[tuple[str, str]]) -> dict:
    """Scan parsed segments and return a plain report dict.

    Input segments (everything except the assistant answer) go through
    scan_tagged so an instruction in tool output is reported as the
    boundary crossing it is. The assistant answer is scanned on its
    own with the output-side scanners (prompt_leak, exfiltration)
    added to the default set.
    """
    inputs = [(source, text) for source, text in segments if source != "assistant"]
    answers = [text for source, text in segments if source == "assistant"]

    input_result = Vault(default_scanners()).scan_tagged(inputs) if inputs else None

    output_vault = Vault(default_scanners() + [PromptLeakScanner(), ExfiltrationScanner()])
    answer_results = [output_vault.scan(text, redact=True) for text in answers]

    blocked = bool(input_result and input_result.blocked) or any(r.blocked for r in answer_results)
    return {
        "blocked": blocked,
        "input": input_result,
        "answers": answer_results,
    }


def print_report(report: dict) -> None:
    input_result = report["input"]
    if input_result is not None:
        print("Assembled input (system, user, tool output):")
        print(f"  blocked: {input_result.blocked}")
        for pf in input_result.findings:
            note = f"  CROSSING: {pf.boundary}" if pf.crossed_boundary else ""
            print(f"  [{pf.source}] {pf.finding.scanner}: {pf.finding.message}{note}")
        if not input_result.findings:
            print("  no findings")
    for result in report["answers"]:
        print("\nAssistant answer (output-side scan):")
        print(f"  blocked: {result.blocked}")
        for finding in result.findings:
            print(f"  {finding.scanner}: {finding.message}")
        if not result.findings:
            print("  no findings")
        if result.redacted_text is not None:
            print(f"  redacted answer: {result.redacted_text}")
    verdict = "BLOCKED" if report["blocked"] else "CLEAN"
    print(f"\nVerdict: {verdict}")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    path = Path(args[0]) if args else DEFAULT_TRANSCRIPT
    segments = parse_transcript(path.read_text(encoding="utf-8"))
    if not segments:
        print(f"no transcript blocks found in {path}", file=sys.stderr)
        return 2
    report = scan_transcript(segments)
    print_report(report)
    return 1 if report["blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
