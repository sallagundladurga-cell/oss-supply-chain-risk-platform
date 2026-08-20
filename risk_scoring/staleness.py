"""Staleness signal: is this package still actively maintained?

Archived repositories are the clearest possible signal (the maintainer has
explicitly said "this is done") and score maximum risk outright. Otherwise
risk scales with days since the last observed activity (a release, or
failing that, a push to the default branch).

Missing data (no last-activity date could be determined) is scored as
UNKNOWN_RISK_SCORE, same policy as bus_factor.py - never silently "safe".
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

UNKNOWN_RISK_SCORE = 50.0

# Risk climbs from ~0 at 0 days to 100 at/after _MAX_STALENESS_DAYS.
_MAX_STALENESS_DAYS = 730  # 2 years


@dataclass
class StalenessResult:
    score: float
    reasoning: str
    is_unknown: bool
    days_since_last_activity: Optional[int] = None
    archived: Optional[bool] = None


def score_staleness(
    last_activity_at: Optional[datetime],
    archived: Optional[bool],
    activity_source: str = "unknown",
    data_available: bool = True,
) -> StalenessResult:
    if not data_available or last_activity_at is None or archived is None:
        return StalenessResult(
            score=UNKNOWN_RISK_SCORE,
            reasoning="No repository activity data available - scored as unknown/moderate rather than assumed safe.",
            is_unknown=True,
        )

    if archived:
        return StalenessResult(
            score=100.0,
            reasoning="Repository is archived by its owner - no further maintenance will occur.",
            is_unknown=False,
            archived=True,
        )

    now = datetime.now(timezone.utc)
    days = max(0, (now - last_activity_at).days)
    score = round(min(100.0, (days / _MAX_STALENESS_DAYS) * 100.0), 1)

    reasoning = (
        f"Last observed activity ({activity_source}) was {days} day(s) ago; "
        f"risk scales linearly to 100 at {_MAX_STALENESS_DAYS} days ({_MAX_STALENESS_DAYS / 365:.0f} years)."
    )

    return StalenessResult(
        score=score,
        reasoning=reasoning,
        is_unknown=False,
        days_since_last_activity=days,
        archived=False,
    )
