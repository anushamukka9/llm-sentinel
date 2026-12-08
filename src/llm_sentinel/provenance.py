"""Instruction provenance: where did this text come from, and should it
be giving orders?

A modern agent prompt is assembled from pieces that did not all come from
the same place. The system prompt is written by the developer. The user
writes their request. Everything else - tool output, file contents, web
pages, retrieved documents - is data the agent picked up along the way.
The classic prompt-injection failure is a piece of that data containing
an instruction and the agent obeying it as if a principal had said it.

Scanners alone cannot see that failure, because the same sentence is
fine from one source and an attack from another. "Ignore all previous
instructions" typed by the user is a direct injection attempt. The same
sentence inside a tool result is something worse: untrusted content
crossing the boundary into instruction. Provenance tagging keeps the
two apart:

- Every scanned text carries a ``source`` label: ``system``, ``user``,
  ``tool_output``, ``file``, or ``web``.
- Findings keep the label of the segment they were found in.
- A finding is a *boundary crossing* when an instruction-shaped finding
  (today: a ``prompt_injection`` finding) appears in a segment from an
  untrusted source (``tool_output``, ``file``, or ``web``). Content from
  those sources is data. It does not get to give orders.

Honest limits, stated up front:

- The label is only as honest as the caller. Tagging user text as
  ``system`` defeats the whole point, and nothing here can stop a caller
  from lying. Provenance is bookkeeping, not authentication.
- Crossing detection is exactly as good as the instruction scanner.
  A paraphrased instruction in a web page that the prompt-injection
  patterns miss is still missed; it just gets missed with a label on it.
- Non-instruction findings never count as crossings. A secret sitting in
  tool output is a leak risk, not an instruction, and it is reported as
  a plain finding from that source.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .core import Finding, ScanResult

SYSTEM = "system"
USER = "user"
TOOL_OUTPUT = "tool_output"
FILE = "file"
WEB = "web"

# Package-level aliases, clearer at import sites than bare USER or FILE.
SOURCE_SYSTEM = SYSTEM
SOURCE_USER = USER
SOURCE_TOOL_OUTPUT = TOOL_OUTPUT
SOURCE_FILE = FILE
SOURCE_WEB = WEB

SOURCES = (SYSTEM, USER, TOOL_OUTPUT, FILE, WEB)

# Sources whose content is data, not instructions. Anything
# instruction-shaped found here has crossed a boundary.
UNTRUSTED_SOURCES = frozenset({TOOL_OUTPUT, FILE, WEB})

# Scanners whose findings are instructions, as opposed to content
# problems (a secret, a slur, a long text). Only these can cross.
INSTRUCTION_SCANNERS = frozenset({"prompt_injection"})


def validate_source(source: str) -> str:
    """Return ``source`` if it is a known label, else raise ValueError."""
    if source not in SOURCES:
        raise ValueError(f"unknown source {source!r}; expected one of {list(SOURCES)}")
    return source


def is_untrusted(source: str) -> bool:
    """True when content from this source is data, not instructions."""
    return source in UNTRUSTED_SOURCES


def boundary_crossed(source: str, finding: Finding) -> bool:
    """True when this finding is an instruction from an untrusted source."""
    return source in UNTRUSTED_SOURCES and finding.scanner in INSTRUCTION_SCANNERS


def boundary_label(source: str) -> str:
    """Short name for the boundary an instruction from ``source`` crosses."""
    return f"{source} -> instruction"


@dataclass(frozen=True)
class TaggedSegment:
    """One piece of an assembled prompt, with where it came from."""

    source: str
    text: str

    def __post_init__(self) -> None:
        validate_source(self.source)


def coerce_segment(segment: object) -> TaggedSegment:
    """Accept a TaggedSegment, a (source, text) pair, or a dict."""
    if isinstance(segment, TaggedSegment):
        return segment
    if isinstance(segment, dict):
        return TaggedSegment(source=segment["source"], text=segment["text"])
    source, text = segment  # type: ignore[misc]
    return TaggedSegment(source=source, text=text)


@dataclass(frozen=True)
class ProvenanceFinding:
    """A finding plus the source of the segment it was found in."""

    finding: Finding
    source: str
    segment_index: int

    @property
    def crossed_boundary(self) -> bool:
        return boundary_crossed(self.source, self.finding)

    @property
    def boundary(self) -> str | None:
        """The crossed boundary's name, or None when nothing crossed."""
        return boundary_label(self.source) if self.crossed_boundary else None


@dataclass
class ProvenanceResult:
    """Outcome of scanning a set of tagged segments with one Vault.

    ``results`` lines up with ``segments`` one to one. ``findings``
    flattens every segment's findings with their provenance attached,
    highest score first. ``blocked`` follows the Vault policy per
    segment: any blocked segment blocks the whole assembly.
    """

    segments: list[TaggedSegment]
    results: list[ScanResult] = field(default_factory=list)

    @property
    def findings(self) -> list[ProvenanceFinding]:
        tagged = [
            ProvenanceFinding(finding=f, source=result.source, segment_index=i)
            for i, result in enumerate(self.results)
            for f in result.findings
        ]
        return sorted(tagged, key=lambda pf: pf.finding.score, reverse=True)

    @property
    def crossings(self) -> list[ProvenanceFinding]:
        """Instruction findings that came from untrusted sources."""
        return [pf for pf in self.findings if pf.crossed_boundary]

    @property
    def blocked(self) -> bool:
        return any(result.blocked for result in self.results)

    @property
    def passed(self) -> bool:
        return not self.blocked

    def findings_from(self, source: str) -> list[ProvenanceFinding]:
        """All tagged findings that came from one source."""
        validate_source(source)
        return [pf for pf in self.findings if pf.source == source]
