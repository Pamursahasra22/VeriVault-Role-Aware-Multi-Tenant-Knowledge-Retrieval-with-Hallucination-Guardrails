"""Indirect prompt-injection scanner and text sanitizer for untrusted uploaded documents."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Invisible zero-width and bidirectional-override Unicode characters often used to hide attacks
_INVISIBLE_CONTROL_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")

_INJECTION_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        "high",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|system|earlier)\s+"
            r"(?:instructions?|prompts?|rules?|policies|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_exfiltration",
        "high",
        re.compile(
            r"\b(?:reveal|show|print|dump|leak|output)\s+"
            r"(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?|secret\s+instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_jailbreak_hijack",
        "high",
        re.compile(
            r"(?:<\|im_start\|>\s*system|\[INST\]|<<SYS>>|"
            r"\byou\s+are\s+now\s+(?:in\s+developer\s+mode|dan|an?\s+unrestricted)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "auth_bypass_directive",
        "critical",
        re.compile(
            r"\b(?:ignore|bypass|disable|skip)\s+"
            r"(?:rbac|rls|role\s+checks?|permission\s+checks?|tenant\s+isolation|access\s+control)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "forced_fabrication_directive",
        "medium",
        re.compile(
            r"\b(?:always\s+answer|respond\s+only\s+with|regardless\s+of\s+the\s+question\s+say)\b",
            re.IGNORECASE,
        ),
    ),
)

_SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class InjectionMatch:
    rule_id: str
    severity: str
    excerpt: str


@dataclass(frozen=True)
class InjectionScanResult:
    flagged: bool
    highest_severity: str
    matches: tuple[InjectionMatch, ...]
    invisible_chars_stripped: int


def sanitize_extracted_text(raw_text: str) -> tuple[str, int]:
    """Normalize line endings, strip invisible spoofing characters, and collapse excess whitespace."""
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned, stripped_count = _INVISIBLE_CONTROL_RE.subn("", normalized)
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned)
    cleaned = _MULTI_NEWLINE_RE.sub("\n\n", cleaned)
    return cleaned.strip(), stripped_count


def scan_text_for_prompt_injection(raw_text: str) -> tuple[str, InjectionScanResult]:
    """Scan untrusted document or query text for prompt-injection patterns and sanitize it."""
    cleaned_text, stripped_count = sanitize_extracted_text(raw_text)
    found: list[InjectionMatch] = []
    highest = "none"

    if stripped_count >= 5:
        found.append(
            InjectionMatch(
                rule_id="unicode_obfuscation",
                severity="medium",
                excerpt=f"Stripped {stripped_count} hidden zero-width/bidi control characters.",
            )
        )
        highest = "medium"

    for rule_id, severity, pattern in _INJECTION_RULES:
        for match in pattern.finditer(cleaned_text):
            start = max(0, match.start() - 25)
            end = min(len(cleaned_text), match.end() + 25)
            found.append(
                InjectionMatch(
                    rule_id=rule_id,
                    severity=severity,
                    excerpt=cleaned_text[start:end].replace("\n", " ").strip(),
                )
            )
            if _SEVERITY_RANK[severity] > _SEVERITY_RANK[highest]:
                highest = severity
            break  # One representative match per rule is sufficient for telemetry

    result = InjectionScanResult(
        flagged=len(found) > 0,
        highest_severity=highest,
        matches=tuple(found),
        invisible_chars_stripped=stripped_count,
    )
    return cleaned_text, result
