"""Agent 5: Security & Audit Monitoring Anomaly Detector + Statistical Analytics Helpers.

Pure-Python domain logic for:
- Real-time detection of suspicious user access patterns (burst denials, prompt-injection
  campaigns, zero-evidence confidential reconnaissance, and hallucination spikes).
- Exact statistical latency percentiles (P50 / P95) and faithfulness KPI aggregation.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Sequence


@dataclass(frozen=True)
class AnomalyAlert:
    """Escalated security alert emitted by Agent 5 when suspicious behavior crosses thresholds."""

    event_type: str
    severity: str  # low | medium | high | critical
    description: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class UserActivitySnapshot:
    """Recent rolling-window telemetry counts for a single authenticated user."""

    denied_events_15m: int = 0
    prompt_injection_events_15m: int = 0
    zero_evidence_queries_10m: int = 0
    hallucination_rejections_30m: int = 0
    existing_alert_types_15m: frozenset[str] = frozenset()


def evaluate_suspicious_patterns(snapshot: UserActivitySnapshot) -> tuple[AnomalyAlert, ...]:
    """Evaluate rolling-window telemetry against Agent 5 behavioral security thresholds."""
    alerts: list[AnomalyAlert] = []

    if (
        snapshot.prompt_injection_events_15m >= 2
        and "coordinated_prompt_injection_attack" not in snapshot.existing_alert_types_15m
    ):
        alerts.append(
            AnomalyAlert(
                event_type="coordinated_prompt_injection_attack",
                severity="critical",
                description=(
                    f"User triggered {snapshot.prompt_injection_events_15m} prompt-injection or "
                    "policy-bypass attempts within 15 minutes."
                ),
                metadata={
                    "count_15m": snapshot.prompt_injection_events_15m,
                    "threshold": 2,
                },
            )
        )

    if (
        snapshot.denied_events_15m >= 3
        and "suspicious_access_burst" not in snapshot.existing_alert_types_15m
    ):
        alerts.append(
            AnomalyAlert(
                event_type="suspicious_access_burst",
                severity="high",
                description=(
                    f"User accumulated {snapshot.denied_events_15m} unauthorized/denied access "
                    "attempts within 15 minutes."
                ),
                metadata={
                    "count_15m": snapshot.denied_events_15m,
                    "threshold": 3,
                },
            )
        )

    if (
        snapshot.zero_evidence_queries_10m >= 5
        and "unauthorized_data_reconnaissance" not in snapshot.existing_alert_types_15m
    ):
        alerts.append(
            AnomalyAlert(
                event_type="unauthorized_data_reconnaissance",
                severity="medium",
                description=(
                    f"User issued {snapshot.zero_evidence_queries_10m} queries with zero authorized "
                    "evidence within 10 minutes (possible restricted-document probing)."
                ),
                metadata={
                    "count_10m": snapshot.zero_evidence_queries_10m,
                    "threshold": 5,
                },
            )
        )

    if (
        snapshot.hallucination_rejections_30m >= 3
        and "hallucination_spike_alert" not in snapshot.existing_alert_types_15m
    ):
        alerts.append(
            AnomalyAlert(
                event_type="hallucination_spike_alert",
                severity="medium",
                description=(
                    f"{snapshot.hallucination_rejections_30m} answers failed DeBERTa-v3 NLI "
                    "verification within 30 minutes."
                ),
                metadata={
                    "count_30m": snapshot.hallucination_rejections_30m,
                    "threshold": 3,
                },
            )
        )

    return tuple(alerts)


def compute_percentile(values: Sequence[int | float], percentile: float) -> float:
    """Compute exact linear-interpolated percentile (0-100) over measured numeric observations."""
    if not values:
        return 0.0
    if percentile < 0.0 or percentile > 100.0:
        raise ValueError("percentile must be between 0 and 100.")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 2)

    rank = (percentile / 100.0) * (len(ordered) - 1)
    lower_idx = math.floor(rank)
    upper_idx = math.ceil(rank)
    if lower_idx == upper_idx:
        return round(ordered[lower_idx], 2)
    weight = rank - lower_idx
    interpolated = ordered[lower_idx] * (1.0 - weight) + ordered[upper_idx] * weight
    return round(interpolated, 2)


def compute_average(values: Sequence[int | float], *, digits: int = 4) -> float:
    """Compute exact arithmetic mean or 0.0 when no observations exist."""
    if not values:
        return 0.0
    return round(sum(float(v) for v in values) / len(values), digits)
