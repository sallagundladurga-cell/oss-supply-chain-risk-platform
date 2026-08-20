"""Bus-factor signal: how concentrated is maintenance in too few hands?

Two things matter, and are blended:
  * Raw contributor count - a project with 1-2 contributors is fragile no
    matter how the commits are distributed.
  * Commit concentration - even a project with 20 contributors is
    fragile if one person made 95% of the commits and everyone else made
    a handful of drive-by fixes.

Missing data (no GitHub repo could be resolved for the package, or the
GitHub fetch failed) is scored as UNKNOWN_RISK_SCORE (50 = "moderate"),
never as 0 ("safe"). Silently treating "we don't know" as "it's fine"
would hide exactly the packages that most need a human to look closer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ingestion.github_client import Contributor

UNKNOWN_RISK_SCORE = 50.0
_SATURATION_CONTRIBUTOR_COUNT = 10  # count_risk bottoms out at this many contributors


@dataclass
class BusFactorResult:
    score: float  # 0 (healthy) - 100 (single point of failure)
    reasoning: str
    is_unknown: bool
    contributor_count: Optional[int] = None
    top_contributor_share: Optional[float] = None


def score_bus_factor(
    contributors: Optional[list[Contributor]], data_available: bool = True
) -> BusFactorResult:
    if not data_available or contributors is None:
        return BusFactorResult(
            score=UNKNOWN_RISK_SCORE,
            reasoning="No GitHub contributor data available (repository could not be resolved or fetched) - scored as unknown/moderate rather than assumed safe.",
            is_unknown=True,
        )

    if len(contributors) == 0:
        return BusFactorResult(
            score=UNKNOWN_RISK_SCORE,
            reasoning="GitHub returned zero contributors - scored as unknown/moderate.",
            is_unknown=True,
        )

    n = len(contributors)
    total_contributions = sum(c.contributions for c in contributors)
    top1_share = (contributors[0].contributions / total_contributions) if total_contributions > 0 else 1.0

    count_risk = max(0.0, 100.0 - min(n, _SATURATION_CONTRIBUTOR_COUNT) * (100.0 / _SATURATION_CONTRIBUTOR_COUNT))
    concentration_risk = top1_share * 100.0

    score = round(0.5 * count_risk + 0.5 * concentration_risk, 1)

    reasoning = (
        f"{n} known contributor(s); top contributor accounts for "
        f"{top1_share * 100:.0f}% of observed commits. "
        f"Contributor-count risk={count_risk:.0f}, concentration risk={concentration_risk:.0f}."
    )

    return BusFactorResult(
        score=score,
        reasoning=reasoning,
        is_unknown=False,
        contributor_count=n,
        top_contributor_share=round(top1_share, 3),
    )
