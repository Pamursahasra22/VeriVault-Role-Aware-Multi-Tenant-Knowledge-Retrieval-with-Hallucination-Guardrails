"""DeBERTa-v3 Natural Language Inference (NLI) service for claim-level hallucination verification.

Supports both 3-class MNLI/ANLI checkpoints (entailment / neutral / contradiction) and
2-class DocNLI checkpoints (entailment / not_entailment) by inspecting model.config.id2label.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, Sequence

if TYPE_CHECKING:
    from app.core.config import Settings

_NUMBER_UNIT_RE = re.compile(
    r"\b(\d+(?:,\d{3})*(?:\.\d+)?)\s*(%|percent|days?|weeks?|months?|years?|hours?|usd|inr|eur|gbp|dollars?)?\b",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[a-z]{3,}")
_NEGATION_RE = re.compile(
    r"\b(?:not|never|no\s+longer|prohibited|forbidden|ineligible|cannot|can't|won't|unable|denied|excluded)\b",
    re.IGNORECASE,
)
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the", "and", "for", "are", "with", "that", "this", "from", "have", "has",
        "was", "were", "will", "would", "should", "can", "may", "our", "your",
        "their", "they", "them", "been", "being", "into", "about", "each", "per",
    }
)


@dataclass(frozen=True)
class NLIScore:
    """Calibrated probability distribution over NLI classes for one (premise, hypothesis) pair."""

    entailment: float
    neutral: float
    contradiction: float
    model_name: str


class NLIProviderProtocol(Protocol):
    """Protocol implemented by DeBERTaNLIModel and deterministic offline test doubles."""

    @property
    def model_name(self) -> str: ...

    def predict_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[NLIScore]: ...


def _extract_content_words(text: str) -> set[str]:
    return {w for w in _WORD_RE.findall(text.lower()) if w not in _STOPWORDS}


def _extract_numeric_tokens(text: str) -> set[tuple[str, str]]:
    """Extract normalized (number, normalized_unit) pairs from text."""
    results: set[tuple[str, str]] = set()
    for num_raw, unit_raw in _NUMBER_UNIT_RE.findall(text):
        num = num_raw.replace(",", "")
        unit = (unit_raw or "").lower().rstrip("s")
        if unit == "percent":
            unit = "%"
        results.add((num, unit))
    return results


def detect_numeric_or_polarity_contradiction(premise: str, hypothesis: str) -> bool:
    """Detect concrete numeric conflicts (e.g. 15 days vs 25 days) or negation flips on shared topics."""
    p_words = _extract_content_words(premise)
    h_words = _extract_content_words(hypothesis)
    if not p_words or not h_words:
        return False

    shared = p_words.intersection(h_words)
    overlap_ratio = len(shared) / max(1, min(len(p_words), len(h_words)))
    if overlap_ratio < 0.30:
        return False

    # 1. Concrete numeric conflict on matching unit (e.g., "15 days" vs "25 days", "18%" vs "25%")
    p_nums = _extract_numeric_tokens(premise)
    h_nums = _extract_numeric_tokens(hypothesis)
    if p_nums and h_nums:
        p_by_unit: dict[str, set[str]] = {}
        for num, unit in p_nums:
            p_by_unit.setdefault(unit, set()).add(num)
        for num, unit in h_nums:
            if unit in p_by_unit and num not in p_by_unit[unit]:
                return True
            if unit == "" and "" in p_by_unit and num not in p_by_unit[""]:
                return True

    # 2. Explicit negation polarity flip on the best-matching sentence of the premise
    if overlap_ratio >= 0.50:
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", premise.strip()) if s.strip()]
        target_span = premise
        if len(sentences) > 1:
            scored_sentences = [
                (len(_extract_content_words(sent).intersection(h_words)), sent)
                for sent in sentences
            ]
            best_overlap, best_sent = max(scored_sentences, key=lambda pair: pair[0])
            if best_overlap > 0:
                target_span = best_sent
        p_neg = bool(_NEGATION_RE.search(target_span))
        h_neg = bool(_NEGATION_RE.search(hypothesis))
        if p_neg != h_neg:
            return True

    return False


def map_logits_to_nli_score(
    probs_by_label: dict[str, float],
    *,
    premise: str,
    hypothesis: str,
    model_name: str,
) -> NLIScore:
    """Normalize HuggingFace 3-class or 2-class DeBERTa-v3 NLI label probabilities into NLIScore."""
    lowered = {k.strip().lower(): float(v) for k, v in probs_by_label.items()}

    entail = 0.0
    neutral = 0.0
    contra = 0.0
    not_entail: float | None = None

    for label, prob in lowered.items():
        if "not_entail" in label or "non_entail" in label:
            not_entail = prob
        elif "entail" in label:
            entail = prob
        elif "contra" in label:
            contra = prob
        elif "neutral" in label:
            neutral = prob

    # Handle 2-class DocNLI checkpoints (entailment / not_entailment) cleanly
    if not_entail is not None and contra == 0.0 and neutral == 0.0:
        if detect_numeric_or_polarity_contradiction(premise, hypothesis):
            contra = not_entail
            neutral = 0.0
        else:
            neutral = not_entail
            contra = 0.0
    elif detect_numeric_or_polarity_contradiction(premise, hypothesis) and contra < 0.75:
        # Guard against soft NLI smoothing on explicit numeric mismatches (e.g., 15 vs 25 days)
        shifted = max(contra, min(0.95, 1.0 - entail * 0.2))
        entail = min(entail, round(1.0 - shifted, 6))
        contra = round(shifted, 6)
        neutral = max(0.0, round(1.0 - entail - contra, 6))

    total = entail + neutral + contra
    if total > 0:
        entail /= total
        neutral /= total
        contra /= total

    return NLIScore(
        entailment=round(max(0.0, min(1.0, entail)), 6),
        neutral=round(max(0.0, min(1.0, neutral)), 6),
        contradiction=round(max(0.0, min(1.0, contra)), 6),
        model_name=model_name,
    )


def resolve_nli_device(requested_device: str = "auto") -> str:
    """Select optimal PyTorch device (cuda, mps, or cpu) when running real DeBERTa-v3 inference."""
    choice = (requested_device or "auto").strip().lower()
    if choice in {"cpu", "cuda", "mps"}:
        return choice
    try:
        import torch

        if torch.cuda.is_available():
            return "cuda"
        if getattr(torch.backends, "mps", None) and torch.backends.mps.is_available():
            return "mps"
    except ImportError:
        pass
    return "cpu"


class DeBERTaNLIModel:
    """Production local DeBERTa-v3 NLI verifier backed by HuggingFace Transformers + PyTorch."""

    def __init__(
        self,
        model_name: str = "MoritzLaurer/DeBERTa-v3-small-mnli-fever-docnli-ling-2c",
        device: str = "auto",
        max_length: int = 512,
        batch_size: int = 16,
    ) -> None:
        self._model_name = model_name
        self._requested_device = device
        self._max_length = max_length
        self._batch_size = batch_size
        self._tokenizer = None
        self._model = None
        self._resolved_device: str | None = None

    @property
    def model_name(self) -> str:
        return self._model_name

    def _ensure_loaded(self) -> None:
        if self._model is not None and self._tokenizer is not None:
            return
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self._resolved_device = resolve_nli_device(self._requested_device)
        # Load only standard HuggingFace weights without enabling remote code execution
        self._tokenizer = AutoTokenizer.from_pretrained(self._model_name)
        self._model = AutoModelForSequenceClassification.from_pretrained(self._model_name)
        self._model.to(self._resolved_device)
        self._model.eval()
        # Keep PyTorch inference strictly gradient-free
        torch.set_grad_enabled(False)

    def predict_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[NLIScore]:
        """Batch-score (premise, hypothesis) pairs using DeBERTa-v3 NLI."""
        if not pairs:
            return []

        import torch

        self._ensure_loaded()
        assert self._tokenizer is not None
        assert self._model is not None
        assert self._resolved_device is not None

        id2label: dict[int, str] = {
            int(idx): str(label) for idx, label in self._model.config.id2label.items()
        }
        scores: list[NLIScore] = []

        with torch.no_grad():
            for offset in range(0, len(pairs), self._batch_size):
                batch = pairs[offset : offset + self._batch_size]
                premises = [p for p, _ in batch]
                hypotheses = [h for _, h in batch]
                encoded = self._tokenizer(
                    premises,
                    hypotheses,
                    truncation=True,
                    max_length=self._max_length,
                    padding=True,
                    return_tensors="pt",
                )
                encoded = {k: v.to(self._resolved_device) for k, v in encoded.items()}
                logits = self._model(**encoded).logits
                probs = torch.softmax(logits, dim=-1).detach().cpu().tolist()

                for (premise, hypothesis), row_probs in zip(batch, probs):
                    probs_by_label = {
                        id2label.get(idx, str(idx)): float(prob)
                        for idx, prob in enumerate(row_probs)
                    }
                    scores.append(
                        map_logits_to_nli_score(
                            probs_by_label,
                            premise=premise,
                            hypothesis=hypothesis,
                            model_name=self._model_name,
                        )
                    )

        return scores


class HeuristicTestNLIProvider:
    """Offline deterministic NLI test double ONLY for unit tests without HuggingFace/PyTorch."""

    @property
    def model_name(self) -> str:
        return "offline-test-nli-double"

    def predict_pairs(self, pairs: Sequence[tuple[str, str]]) -> list[NLIScore]:
        results: list[NLIScore] = []
        for premise, hypothesis in pairs:
            if detect_numeric_or_polarity_contradiction(premise, hypothesis):
                results.append(
                    NLIScore(
                        entailment=0.04,
                        neutral=0.06,
                        contradiction=0.90,
                        model_name=self.model_name,
                    )
                )
                continue

            p_words = _extract_content_words(premise)
            h_words = _extract_content_words(hypothesis)
            p_nums = _extract_numeric_tokens(premise)
            h_nums = _extract_numeric_tokens(hypothesis)

            if not h_words:
                results.append(
                    NLIScore(entailment=0.0, neutral=1.0, contradiction=0.0, model_name=self.model_name)
                )
                continue

            coverage = len(p_words.intersection(h_words)) / len(h_words)
            nums_supported = h_nums.issubset(p_nums) if h_nums else True

            if coverage >= 0.55 and nums_supported:
                entail = min(0.96, round(0.55 + 0.40 * coverage, 4))
                neutral = round(max(0.02, 1.0 - entail - 0.02), 4)
                contra = round(max(0.0, 1.0 - entail - neutral), 4)
            else:
                entail = round(min(0.40, coverage * 0.5), 4)
                contra = 0.05
                neutral = round(max(0.0, 1.0 - entail - contra), 4)

            results.append(
                NLIScore(
                    entailment=entail,
                    neutral=neutral,
                    contradiction=contra,
                    model_name=self.model_name,
                )
            )
        return results


_nli_singleton: DeBERTaNLIModel | None = None


def get_nli_model(settings: Settings) -> DeBERTaNLIModel:
    """Return cached production DeBERTa-v3 NLI model configured from application Settings."""
    global _nli_singleton
    if _nli_singleton is None:
        _nli_singleton = DeBERTaNLIModel(
            model_name=settings.nli_model_name,
            device=settings.nli_device,
        )
    return _nli_singleton
