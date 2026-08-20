"""Combines bus-factor, staleness, and vulnerability signals into one
documented, weighted 0-100 risk score per package.

This is deliberately NOT a black box: the weighting is a parameter (not a
hardcoded magic formula), and every score comes back with the reasoning
behind each component alongside the final number, so a human reviewing a
package's score can see exactly why it landed where it did.

IMPORTANT: this score is a triage signal to help a human prioritize which
dependencies deserve a closer look. It is not, and is not intended to be,
ground truth about any package's actual security or maintenance quality.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from risk_scoring.bus_factor import BusFactorResult
from risk_scoring.staleness import StalenessResult
from risk_scoring.vulnerabilities import VulnerabilityResult

DEFAULT_WEIGHTS = {
    "bus_factor": 0.30,
    "staleness": 0.25,
    "vulnerabilities": 0.45,
}

_TIERS = [
    (80.0, "CRITICAL"),
    (60.0, "HIGH"),
    (30.0, "MODERATE"),
    (0.0, "LOW"),
]


@dataclass
class RiskComponent:
    name: str
    score: float
    weight: float
    contribution: float
    is_unknown: bool
    reasoning: str


@dataclass
class RiskScore:
    total_score: float
    tier: str
    weights_used: dict[str, float]
    components: list[RiskComponent] = field(default_factory=list)


def risk_tier(score: float) -> str:
    for threshold, tier in _TIERS:
        if score >= threshold:
            return tier
    return "LOW"


def compute_risk_score(
    bus_factor: BusFactorResult,
    staleness: StalenessResult,
    vulnerabilities: VulnerabilityResult,
    weights: dict[str, float] | None = None,
) -> RiskScore:
    weights = dict(weights) if weights else dict(DEFAULT_WEIGHTS)

    missing = set(DEFAULT_WEIGHTS) - set(weights)
    if missing:
        raise ValueError(f"weights is missing required component(s): {sorted(missing)}")
    weight_sum = sum(weights.values())
    if weight_sum <= 0:
        raise ValueError("weights must sum to a positive number")
    normalized_weights = {k: v / weight_sum for k, v in weights.items()}

    signals = {
        "bus_factor": bus_factor,
        "staleness": staleness,
        "vulnerabilities": vulnerabilities,
    }

    components = []
    total = 0.0
    for key, result in signals.items():
        w = normalized_weights[key]
        contribution = round(result.score * w, 2)
        total += contribution
        components.append(
            RiskComponent(
                name=key,
                score=result.score,
                weight=round(w, 4),
                contribution=contribution,
                is_unknown=result.is_unknown,
                reasoning=result.reasoning,
            )
        )

    total = round(min(100.0, max(0.0, total)), 1)

    return RiskScore(
        total_score=total,
        tier=risk_tier(total),
        weights_used={k: round(v, 4) for k, v in normalized_weights.items()},
        components=components,
    )
