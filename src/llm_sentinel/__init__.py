"""llm-sentinel: deterministic guardrails for LLM apps.

Scan prompts and outputs for prompt injection, leaked secrets, PII,
toxicity, gibberish, banned topics, and more. No model calls, no network,
no data leaves your process.

Quickstart:
    from llm_sentinel import Vault, default_scanners

    vault = Vault(default_scanners())
    result = vault.scan(user_input)
    if result.blocked:
        ...  # refuse, log, or ask for confirmation

    # or get a redacted copy:
    safe = vault.scan(text, redact=True).redacted_text
"""

from .core import Finding, Scanner, ScanResult
from .normalize import normalize_text, normalize_with_map
from .provenance import (
    SOURCE_FILE,
    SOURCE_SYSTEM,
    SOURCE_TOOL_OUTPUT,
    SOURCE_USER,
    SOURCE_WEB,
    SOURCES,
    ProvenanceFinding,
    ProvenanceResult,
    TaggedSegment,
)
from .scanners import (
    BanTopicsScanner,
    CodeExecutionScanner,
    ExfiltrationScanner,
    GibberishScanner,
    ObfuscationScanner,
    PIIScanner,
    PromptInjectionScanner,
    PromptLeakScanner,
    RegexScanner,
    SecretsScanner,
    TokenLimitScanner,
    ToxicityScanner,
    URLAllowlistScanner,
    default_scanners,
)
from .vault import COLLECT_ALL, FAIL_FAST, Vault, redact_spans
from .wrapper import GuardedError, guarded

__version__ = "0.10.0"

__all__ = [
    "COLLECT_ALL",
    "FAIL_FAST",
    "SOURCE_FILE",
    "SOURCE_SYSTEM",
    "SOURCE_TOOL_OUTPUT",
    "SOURCE_USER",
    "SOURCE_WEB",
    "SOURCES",
    "ProvenanceFinding",
    "ProvenanceResult",
    "TaggedSegment",
    "BanTopicsScanner",
    "CodeExecutionScanner",
    "ExfiltrationScanner",
    "Finding",
    "GibberishScanner",
    "GuardedError",
    "ObfuscationScanner",
    "PIIScanner",
    "PromptInjectionScanner",
    "PromptLeakScanner",
    "RegexScanner",
    "Scanner",
    "ScanResult",
    "SecretsScanner",
    "TokenLimitScanner",
    "ToxicityScanner",
    "URLAllowlistScanner",
    "Vault",
    "default_scanners",
    "guarded",
    "normalize_text",
    "normalize_with_map",
    "redact_spans",
]
