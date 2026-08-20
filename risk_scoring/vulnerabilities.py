"""Known-vulnerability signal, sourced from OSV.dev.

Unlike bus_factor/staleness, "we asked OSV and it found zero
vulnerabilities" IS a real, informative answer (score 0) - it is not the
same as "we don't know". The unknown/moderate-default policy instead
applies when OSV could not be reached at all, or when the report is
synthetic (offline mode) rather than a real query result.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ingestion.osv_client import Vulnerability

UNKNOWN_RISK_SCORE = 50.0

_SEVERITY_POINTS = {
    "CRITICAL": 90.0,
    "HIGH": 65.0,
    "MODERATE": 35.0,
    "MEDIUM": 35.0,
    "LOW": 15.0,
}
_DEFAULT_SEVERITY_POINTS = 35.0  # unlabeled severity: treat as moderate, not "safe"
_ADDITIONAL_VULN_INCREMENT = 5.0  # each extra vuln beyond the worst one nudges risk up


@dataclass
class VulnerabilityResult:
    score: float
    reasoning: str
    is_unknown: bool
    vulnerability_count: Optional[int] = None
    worst_severity: Optional[str] = None


def score_vulnerabilities(
    vulnerabilities: Optional[list[Vulnerability]],
    data_available: bool = True,
    is_synthetic: bool = False,
) -> VulnerabilityResult:
    if not data_available or vulnerabilities is None or is_synthetic:
        reason = (
            "OSV.dev data is synthetic/offline for this package - scored as unknown/moderate."
            if is_synthetic
            else "OSV.dev could not be queried for this package - scored as unknown/moderate rather than assumed safe."
        )
        return VulnerabilityResult(score=UNKNOWN_RISK_SCORE, reasoning=reason, is_unknown=True)

    if len(vulnerabilities) == 0:
        return VulnerabilityResult(
            score=0.0,
            reasoning="OSV.dev reports no known vulnerabilities for this package version.",
            is_unknown=False,
            vulnerability_count=0,
            worst_severity=None,
        )

    points = [
        _SEVERITY_POINTS.get((v.severity or "").upper(), _DEFAULT_SEVERITY_POINTS) for v in vulnerabilities
    ]
    worst_points = max(points)
    worst_idx = points.index(worst_points)
    worst_severity = vulnerabilities[worst_idx].severity or "UNLABELED"

    score = round(min(100.0, worst_points + _ADDITIONAL_VULN_INCREMENT * (len(vulnerabilities) - 1)), 1)

    reasoning = (
        f"{len(vulnerabilities)} known vulnerability(ies) via OSV.dev; worst severity: {worst_severity}."
    )

    return VulnerabilityResult(
        score=score,
        reasoning=reasoning,
        is_unknown=False,
        vulnerability_count=len(vulnerabilities),
        worst_severity=worst_severity,
    )
