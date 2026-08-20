"""Unit tests for risk_scoring/*.

Covers each signal in isolation (bus-factor, staleness, vulnerability
weighting) and, critically, how each signal handles missing data - it
must be scored as unknown/moderate (50), never silently as "safe" (0).
Also covers the combined weighted score and custom weight overrides.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ingestion.github_client import Contributor
from ingestion.osv_client import Vulnerability
from risk_scoring.bus_factor import UNKNOWN_RISK_SCORE as BUS_FACTOR_UNKNOWN
from risk_scoring.bus_factor import score_bus_factor
from risk_scoring.staleness import UNKNOWN_RISK_SCORE as STALENESS_UNKNOWN
from risk_scoring.staleness import score_staleness
from risk_scoring.vulnerabilities import UNKNOWN_RISK_SCORE as VULN_UNKNOWN
from risk_scoring.vulnerabilities import score_vulnerabilities
from risk_scoring.score import compute_risk_score, risk_tier


# --- bus factor -------------------------------------------------------


def test_bus_factor_single_contributor_is_high_risk():
    result = score_bus_factor([Contributor(login="solo", contributions=500)])
    assert result.is_unknown is False
    assert result.score >= 90.0


def test_bus_factor_many_even_contributors_is_low_risk():
    contributors = [Contributor(login=f"dev{i}", contributions=100) for i in range(20)]
    result = score_bus_factor(contributors)
    assert result.is_unknown is False
    assert result.score <= 10.0


def test_bus_factor_concentrated_among_many_is_still_risky():
    contributors = [Contributor(login="lead", contributions=950)] + [
        Contributor(login=f"drive-by{i}", contributions=5) for i in range(10)
    ]
    result = score_bus_factor(contributors)
    assert result.is_unknown is False
    # 11 contributors nominally, but 95% concentration should keep risk high.
    assert result.score >= 45.0


def test_bus_factor_missing_data_is_unknown_not_safe():
    result = score_bus_factor(None, data_available=False)
    assert result.is_unknown is True
    assert result.score == BUS_FACTOR_UNKNOWN
    assert result.score != 0.0


def test_bus_factor_empty_contributor_list_is_unknown():
    result = score_bus_factor([])
    assert result.is_unknown is True
    assert result.score == BUS_FACTOR_UNKNOWN


# --- staleness ----------------------------------------------------------


def test_staleness_archived_is_maximum_risk():
    result = score_staleness(datetime.now(timezone.utc), archived=True, activity_source="push")
    assert result.score == 100.0
    assert result.is_unknown is False


def test_staleness_recent_release_is_low_risk():
    result = score_staleness(
        datetime.now(timezone.utc) - timedelta(days=10), archived=False, activity_source="release"
    )
    assert result.is_unknown is False
    assert result.score < 10.0


def test_staleness_old_release_is_high_risk():
    result = score_staleness(
        datetime.now(timezone.utc) - timedelta(days=1200), archived=False, activity_source="release"
    )
    assert result.is_unknown is False
    assert result.score == 100.0


def test_staleness_missing_data_is_unknown_not_safe():
    result = score_staleness(None, archived=None, data_available=False)
    assert result.is_unknown is True
    assert result.score == STALENESS_UNKNOWN
    assert result.score != 0.0


# --- vulnerabilities ------------------------------------------------------


def test_vulnerabilities_none_found_is_zero_risk():
    result = score_vulnerabilities([])
    assert result.is_unknown is False
    assert result.score == 0.0


def test_vulnerabilities_critical_is_high_risk():
    result = score_vulnerabilities([Vulnerability(id="OSV-1", summary="bad", severity="CRITICAL")])
    assert result.is_unknown is False
    assert result.score >= 85.0


def test_vulnerabilities_multiple_increases_score_beyond_worst_alone():
    single = score_vulnerabilities([Vulnerability(id="OSV-1", summary="x", severity="HIGH")])
    multiple = score_vulnerabilities(
        [
            Vulnerability(id="OSV-1", summary="x", severity="HIGH"),
            Vulnerability(id="OSV-2", summary="y", severity="LOW"),
            Vulnerability(id="OSV-3", summary="z", severity="LOW"),
        ]
    )
    assert multiple.score > single.score


def test_vulnerabilities_offline_synthetic_is_unknown_not_safe():
    result = score_vulnerabilities([], is_synthetic=True)
    assert result.is_unknown is True
    assert result.score == VULN_UNKNOWN
    assert result.score != 0.0


def test_vulnerabilities_unreachable_is_unknown_not_safe():
    result = score_vulnerabilities(None, data_available=False)
    assert result.is_unknown is True
    assert result.score == VULN_UNKNOWN


# --- combined weighted score ----------------------------------------------


def test_combined_score_respects_custom_weights():
    bus_factor = score_bus_factor([Contributor(login="solo", contributions=500)])  # high risk
    staleness = score_staleness(
        datetime.now(timezone.utc) - timedelta(days=1), archived=False, activity_source="release"
    )  # low risk
    vulns = score_vulnerabilities([])  # zero risk

    heavy_on_bus_factor = compute_risk_score(
        bus_factor, staleness, vulns, weights={"bus_factor": 0.9, "staleness": 0.05, "vulnerabilities": 0.05}
    )
    heavy_on_staleness = compute_risk_score(
        bus_factor, staleness, vulns, weights={"bus_factor": 0.05, "staleness": 0.9, "vulnerabilities": 0.05}
    )

    # Same underlying signals, different weights -> materially different totals.
    assert heavy_on_bus_factor.total_score > heavy_on_staleness.total_score


def test_combined_score_weights_are_normalized_and_reported():
    bus_factor = score_bus_factor([Contributor(login="solo", contributions=100)])
    staleness = score_staleness(datetime.now(timezone.utc), archived=False, activity_source="push")
    vulns = score_vulnerabilities([])

    result = compute_risk_score(bus_factor, staleness, vulns, weights={"bus_factor": 2, "staleness": 1, "vulnerabilities": 1})
    assert abs(sum(result.weights_used.values()) - 1.0) < 1e-6


def test_combined_score_includes_reasoning_for_every_component():
    bus_factor = score_bus_factor(None, data_available=False)
    staleness = score_staleness(None, archived=None, data_available=False)
    vulns = score_vulnerabilities(None, data_available=False)

    result = compute_risk_score(bus_factor, staleness, vulns)

    assert len(result.components) == 3
    for component in result.components:
        assert component.reasoning
        assert component.is_unknown is True

    # All three signals unknown -> total should land exactly on the shared
    # unknown baseline (50), regardless of weighting.
    assert result.total_score == 50.0
    assert result.tier == "MODERATE"


def test_risk_tier_boundaries():
    assert risk_tier(0) == "LOW"
    assert risk_tier(29.9) == "LOW"
    assert risk_tier(30) == "MODERATE"
    assert risk_tier(59.9) == "MODERATE"
    assert risk_tier(60) == "HIGH"
    assert risk_tier(79.9) == "HIGH"
    assert risk_tier(80) == "CRITICAL"
    assert risk_tier(100) == "CRITICAL"
