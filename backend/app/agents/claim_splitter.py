"""Atomic factual claim splitter for Agent 4 (DeBERTa-v3 Hallucination Verification)."""

from __future__ import annotations

import re
from dataclasses import dataclass

_CITATION_GROUP_RE = re.compile(r"\[((?:\s*S\d+\s*,?\s*)+)\]")
_SINGLE_TAG_RE = re.compile(r"S(\d+)")
_BULLET_PREFIX_RE = re.compile(r"^\s*(?:[-*•]+|\d+[.)])\s+")

# Abbreviation-safe and decimal-safe sentence boundary splitter
_SENTENCE_SPLIT_RE = re.compile(
    r"(?<!\bDr\.)(?<!\bMr\.)(?<!\bMrs\.)(?<!\bMs\.)(?<!\bProf\.)"
    r"(?<!\bInc\.)(?<!\bLtd\.)(?<!\bCorp\.)(?<!\bNo\.)(?<!\bFig\.)"
    r"(?<!\be\.g\.)(?<!\bi\.e\.)(?<!\bvs\.)(?<!\bU\.S\.)(?<!\bp\.)"
    r"(?<!\d\.)(?<=[.!?])\s+(?=[A-Z0-9\"'(])"
)

_BOILERPLATE_PREFIXES: tuple[str, ...] = (
    "based on the provided documents",
    "based on the authorized documents",
    "according to the provided evidence",
    "here is a summary",
    "in summary",
    "to summarize",
    "please note",
)

_COMPOUND_CLAUSE_SPLIT_RE = re.compile(
    r",\s+(?:and|while|whereas|however|additionally|furthermore)\s+",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ClaimCandidate:
    """Single atomic factual claim extracted from an LLM answer with its cited source tags."""

    text: str
    cited_tags: tuple[str, ...]


def _extract_tags_and_clean(segment: str) -> tuple[str, tuple[str, ...]]:
    tags: list[str] = []
    for match in _CITATION_GROUP_RE.finditer(segment):
        for num in _SINGLE_TAG_RE.findall(match.group(1)):
            tag = f"S{num}"
            if tag not in tags:
                tags.append(tag)
    cleaned = _CITATION_GROUP_RE.sub("", segment)
    cleaned = re.sub(r"\s+([.,;:])", r"\1", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned, tuple(tags)


def _is_boilerplate_only(text: str) -> bool:
    stripped = text.strip().rstrip(":").lower()
    if len(stripped) < 8:
        return True
    return any(stripped == prefix or stripped.startswith(prefix + ":") for prefix in _BOILERPLATE_PREFIXES)


def extract_atomic_claims(answer_text: str, *, max_claims: int = 25) -> tuple[ClaimCandidate, ...]:
    """Decompose a generated answer into atomic factual claims for claim-level NLI verification."""
    if not answer_text or not answer_text.strip():
        return ()

    candidates: list[ClaimCandidate] = []
    seen_normalized: set[str] = set()

    # Process line-by-line first so markdown bullet items are kept cleanly separated
    raw_lines = [line.strip() for line in answer_text.splitlines() if line.strip()]
    for line in raw_lines:
        line_no_bullet = _BULLET_PREFIX_RE.sub("", line).strip()
        if not line_no_bullet:
            continue

        sentences = _SENTENCE_SPLIT_RE.split(line_no_bullet)
        for sentence in sentences:
            cleaned_sentence, tags = _extract_tags_and_clean(sentence)
            if not cleaned_sentence or _is_boilerplate_only(cleaned_sentence):
                continue

            # Split long compound sentences into independent factual clauses when both halves are substantial
            subclauses = _COMPOUND_CLAUSE_SPLIT_RE.split(cleaned_sentence)
            if len(subclauses) > 1 and all(len(c.split()) >= 5 for c in subclauses):
                pieces = subclauses
            else:
                pieces = [cleaned_sentence]

            for piece in pieces:
                final_claim = piece.strip().rstrip(";")
                if not final_claim or _is_boilerplate_only(final_claim):
                    continue
                if final_claim[-1] not in ".!?":
                    final_claim += "."
                norm_key = final_claim.lower()
                if norm_key not in seen_normalized:
                    seen_normalized.add(norm_key)
                    candidates.append(ClaimCandidate(text=final_claim, cited_tags=tags))
                    if len(candidates) >= max_claims:
                        return tuple(candidates)

    return tuple(candidates)
