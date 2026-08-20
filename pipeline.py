"""CLI entrypoint: ingestion -> graph construction -> risk scoring, for one
root package, writing raw CSVs that ACCUMULATE across multiple runs
(different root packages, or re-runs of the same one) into one combined
warehouse rather than overwriting each run's output.

Usage:
    python pipeline.py npm express
    python pipeline.py pypi requests --max-depth 3
    python pipeline.py maven com.google.guava:guava --offline
    python pipeline.py npm left-pad --weights bus_factor=0.5,staleness=0.2,vulnerabilities=0.3

Each run appends rows tagged with a run_id + ingested_at timestamp to the
CSVs under data/raw/. The dbt staging layer (warehouse/) is responsible for
deduplicating to the latest observation per package - see
warehouse/models/staging/.
"""

from __future__ import annotations

import argparse
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from dotenv import load_dotenv

from graph.dependency_graph import DEFAULT_MAX_DEPTH, build_dependency_graph
from ingestion import maven_adapter, npm_adapter, pypi_adapter
from ingestion.github_client import fetch_repo_signals
from ingestion.osv_client import query_vulnerabilities
from ingestion.repo_url import parse_github_url
from risk_scoring.bus_factor import score_bus_factor
from risk_scoring.score import DEFAULT_WEIGHTS, compute_risk_score
from risk_scoring.staleness import score_staleness
from risk_scoring.vulnerabilities import score_vulnerabilities

ADAPTERS = {
    "npm": npm_adapter.fetch_package,
    "pypi": pypi_adapter.fetch_package,
    "maven": maven_adapter.fetch_package,
}

RAW_DATA_DIR = Path(__file__).parent / "data" / "raw"

# Explicit column schemas so every CSV always exists with the right header,
# even on the very first run or when a given run produces zero rows for a
# file (e.g. no known vulnerabilities found for any package) - dbt's
# sources need a stable file to read from regardless of row count.
CSV_SCHEMAS = {
    "packages.csv": [
        "package_id", "ecosystem", "name", "version", "repository_url", "license",
        "depth", "unresolved", "truncated", "is_synthetic", "fetch_error", "run_id", "ingested_at",
    ],
    "edges.csv": ["parent_id", "child_id", "declared_range", "scope", "cycle", "run_id", "ingested_at"],
    "github_signals.csv": [
        "package_id", "owner", "repo", "archived", "contributor_count", "last_activity_at",
        "last_activity_source", "stars", "is_synthetic", "fetch_error", "run_id", "ingested_at",
    ],
    "vulnerabilities.csv": [
        "package_id", "vuln_id", "severity", "summary", "is_synthetic", "run_id", "ingested_at",
    ],
    "risk_scores.csv": [
        "package_id", "ecosystem", "name", "version", "bus_factor_score", "bus_factor_unknown",
        "staleness_score", "staleness_unknown", "vulnerability_score", "vulnerability_unknown",
        "vulnerability_count", "total_score", "tier", "weights_used", "run_id", "ingested_at",
    ],
}


def make_fetch_fn():
    def fetch_fn(name: str, ecosystem: str):
        adapter = ADAPTERS.get(ecosystem)
        if adapter is None:
            raise ValueError(f"unsupported ecosystem: {ecosystem!r}")
        return adapter(name)

    return fetch_fn


def parse_weights(raw: str | None) -> dict[str, float]:
    if not raw:
        return dict(DEFAULT_WEIGHTS)
    weights: dict[str, float] = {}
    for part in raw.split(","):
        key, _, value = part.partition("=")
        key = key.strip()
        if key not in DEFAULT_WEIGHTS:
            raise ValueError(f"unknown weight component {key!r}; expected one of {sorted(DEFAULT_WEIGHTS)}")
        weights[key] = float(value)
    missing = set(DEFAULT_WEIGHTS) - set(weights)
    if missing:
        raise ValueError(f"--weights is missing component(s): {sorted(missing)}")
    return weights


def run_pipeline(
    root_name: str,
    root_ecosystem: str,
    max_depth: int = DEFAULT_MAX_DEPTH,
    offline: bool = False,
    weights: dict[str, float] | None = None,
) -> dict:
    run_id = str(uuid.uuid4())
    ingested_at = datetime.now(timezone.utc).isoformat()

    print(f"[1/3] Building transitive dependency graph for {root_ecosystem}:{root_name} (max_depth={max_depth})...")
    graph = build_dependency_graph(root_name, root_ecosystem, make_fetch_fn(), max_depth=max_depth)
    print(f"      -> {graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges")

    package_rows = []
    edge_rows = []
    github_rows = []
    vuln_rows = []
    risk_rows = []

    print(f"[2/3] Fetching GitHub + OSV signals and scoring {graph.number_of_nodes()} package(s)"
          f"{' (offline mode)' if offline else ''}...")

    for pid, node in graph.nodes(data=True):
        package_rows.append(
            {
                "package_id": pid,
                "ecosystem": node["ecosystem"],
                "name": node["name"],
                "version": node.get("version"),
                "repository_url": node.get("repository_url"),
                "license": node.get("license"),
                "depth": node.get("depth"),
                "unresolved": node.get("unresolved", False),
                "truncated": node.get("truncated", False),
                "is_synthetic": node.get("is_synthetic", False),
                "fetch_error": node.get("fetch_error"),
                "run_id": run_id,
                "ingested_at": ingested_at,
            }
        )

        github_signals = None
        owner_repo = parse_github_url(node.get("repository_url"))
        if not node.get("unresolved") and owner_repo:
            owner, repo = owner_repo
            github_signals = fetch_repo_signals(owner, repo, offline=offline)
            github_rows.append(
                {
                    "package_id": pid,
                    "owner": github_signals.owner,
                    "repo": github_signals.repo,
                    "archived": github_signals.archived,
                    "contributor_count": len(github_signals.contributors),
                    "last_activity_at": github_signals.last_activity_at.isoformat()
                    if github_signals.last_activity_at
                    else None,
                    "last_activity_source": github_signals.last_activity_source,
                    "stars": github_signals.stars,
                    "is_synthetic": github_signals.is_synthetic,
                    "fetch_error": github_signals.fetch_error,
                    "run_id": run_id,
                    "ingested_at": ingested_at,
                }
            )

        vuln_report = None
        if not node.get("unresolved") and node.get("version"):
            vuln_report = query_vulnerabilities(node["name"], node["ecosystem"], node["version"], offline=offline)
            for v in vuln_report.vulnerabilities:
                vuln_rows.append(
                    {
                        "package_id": pid,
                        "vuln_id": v.id,
                        "severity": v.severity,
                        "summary": v.summary,
                        "is_synthetic": vuln_report.is_synthetic,
                        "run_id": run_id,
                        "ingested_at": ingested_at,
                    }
                )

        bus_factor = score_bus_factor(
            github_signals.contributors if github_signals else None,
            data_available=github_signals is not None and github_signals.fetch_error is None,
        )
        staleness = score_staleness(
            github_signals.last_activity_at if github_signals else None,
            github_signals.archived if github_signals else None,
            activity_source=github_signals.last_activity_source if github_signals else "unknown",
            data_available=github_signals is not None and github_signals.fetch_error is None,
        )
        vulns = score_vulnerabilities(
            vuln_report.vulnerabilities if vuln_report else None,
            data_available=vuln_report is not None and vuln_report.fetch_error is None,
            is_synthetic=vuln_report.is_synthetic if vuln_report else False,
        )
        risk = compute_risk_score(bus_factor, staleness, vulns, weights=weights)

        risk_rows.append(
            {
                "package_id": pid,
                "ecosystem": node["ecosystem"],
                "name": node["name"],
                "version": node.get("version"),
                "bus_factor_score": bus_factor.score,
                "bus_factor_unknown": bus_factor.is_unknown,
                "staleness_score": staleness.score,
                "staleness_unknown": staleness.is_unknown,
                "vulnerability_score": vulns.score,
                "vulnerability_unknown": vulns.is_unknown,
                "vulnerability_count": vulns.vulnerability_count,
                "total_score": risk.total_score,
                "tier": risk.tier,
                "weights_used": str(risk.weights_used),
                "run_id": run_id,
                "ingested_at": ingested_at,
            }
        )

    for parent, child, edge in graph.edges(data=True):
        edge_rows.append(
            {
                "parent_id": parent,
                "child_id": child,
                "declared_range": edge.get("declared_range"),
                "scope": edge.get("scope"),
                "cycle": edge.get("cycle", False),
                "run_id": run_id,
                "ingested_at": ingested_at,
            }
        )

    print("[3/3] Writing raw CSVs (appending to data/raw/)...")
    RAW_DATA_DIR.mkdir(parents=True, exist_ok=True)
    _append_csv(package_rows, RAW_DATA_DIR / "packages.csv")
    _append_csv(edge_rows, RAW_DATA_DIR / "edges.csv")
    _append_csv(github_rows, RAW_DATA_DIR / "github_signals.csv")
    _append_csv(vuln_rows, RAW_DATA_DIR / "vulnerabilities.csv")
    _append_csv(risk_rows, RAW_DATA_DIR / "risk_scores.csv")
    for filename, columns in CSV_SCHEMAS.items():
        _ensure_csv_exists(RAW_DATA_DIR / filename, columns)

    tier_counts = pd.DataFrame(risk_rows)["tier"].value_counts().to_dict() if risk_rows else {}
    top_risky = sorted(risk_rows, key=lambda r: r["total_score"], reverse=True)[:5]

    summary = {
        "run_id": run_id,
        "root": f"{root_ecosystem}:{root_name}",
        "node_count": graph.number_of_nodes(),
        "edge_count": graph.number_of_edges(),
        "cycle_edge_count": sum(1 for _, _, e in graph.edges(data=True) if e.get("cycle")),
        "unresolved_count": sum(1 for _, n in graph.nodes(data=True) if n.get("unresolved")),
        "truncated_count": sum(1 for _, n in graph.nodes(data=True) if n.get("truncated")),
        "tier_counts": tier_counts,
        "top_risky": [(r["package_id"], r["total_score"], r["tier"]) for r in top_risky],
    }
    return summary


def _append_csv(rows: list[dict], path: Path) -> None:
    if not rows:
        return
    df = pd.DataFrame(rows)
    write_header = not path.exists()
    df.to_csv(path, mode="a", header=write_header, index=False)


def _ensure_csv_exists(path: Path, columns: list[str]) -> None:
    """Create an empty, header-only CSV if nothing has ever been written to
    it, so dbt sources always have a file to read regardless of whether any
    run so far has produced rows for it (e.g. zero vulnerabilities found)."""
    if not path.exists():
        pd.DataFrame(columns=columns).to_csv(path, index=False)


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ecosystem", choices=["npm", "pypi", "maven"])
    parser.add_argument("package", help="Package name (for maven: 'groupId:artifactId')")
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH)
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use synthetic offline data for GitHub/OSV signals instead of live API calls",
    )
    parser.add_argument(
        "--weights",
        type=str,
        default=None,
        help="Comma-separated weight overrides, e.g. bus_factor=0.5,staleness=0.2,vulnerabilities=0.3",
    )
    args = parser.parse_args()

    weights = parse_weights(args.weights)

    if not args.offline and not os.environ.get("GITHUB_TOKEN"):
        print(
            "[warning] GITHUB_TOKEN not set - GitHub API calls are limited to 60 requests/hour "
            "and may be rate-limited for graphs with many packages. See .env.example.",
            file=sys.stderr,
        )

    summary = run_pipeline(
        args.package, args.ecosystem, max_depth=args.max_depth, offline=args.offline, weights=weights
    )

    print()
    print("=" * 70)
    print(f"Pipeline run complete: {summary['root']}")
    print(f"  Nodes: {summary['node_count']}  Edges: {summary['edge_count']}  Cycle edges: {summary['cycle_edge_count']}")
    print(f"  Unresolved: {summary['unresolved_count']}  Truncated (depth cutoff): {summary['truncated_count']}")
    print(f"  Risk tier breakdown: {summary['tier_counts']}")
    print("  Top 5 riskiest packages:")
    for pid, score, tier in summary["top_risky"]:
        print(f"    {pid:<40} {score:>6.1f}  {tier}")
    print("=" * 70)


if __name__ == "__main__":
    main()
