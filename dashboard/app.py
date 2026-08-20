"""Streamlit dashboard over the dbt-built risk warehouse (data/warehouse/risk_platform.duckdb).

Two views:
  1. A package list, filterable by ecosystem and risk tier, sorted by score.
  2. A single-package inspector: its score breakdown (bus-factor,
     staleness, vulnerabilities) plus its dependency tree with each node
     colored by risk tier.

Run with:
    streamlit run dashboard/app.py
from the project root (so the relative path to the duckdb file resolves).
"""

from __future__ import annotations

from pathlib import Path

import duckdb
import graphviz
import pandas as pd
import streamlit as st

DB_PATH = Path(__file__).parent.parent / "data" / "warehouse" / "risk_platform.duckdb"

TIER_COLORS = {
    "LOW": "#2e7d32",
    "MODERATE": "#f9a825",
    "HIGH": "#ef6c00",
    "CRITICAL": "#c62828",
    None: "#9e9e9e",
}

st.set_page_config(page_title="OSS Supply Chain Risk Platform", layout="wide")


@st.cache_resource
def get_connection():
    if not DB_PATH.exists():
        st.error(
            f"Warehouse not found at {DB_PATH}. Run `python pipeline.py <ecosystem> <package>` "
            "and then `dbt run` (from warehouse/) first."
        )
        st.stop()
    return duckdb.connect(str(DB_PATH), read_only=True)


@st.cache_data
def load_package_risk() -> pd.DataFrame:
    con = get_connection()
    return con.execute("select * from main_marts.mart_package_risk").fetchdf()


@st.cache_data
def load_edges() -> pd.DataFrame:
    con = get_connection()
    return con.execute("select * from main_marts.mart_dependency_edges").fetchdf()


def render_dependency_tree(root_id: str, edges: pd.DataFrame, packages: pd.DataFrame, max_depth: int = 3) -> graphviz.Digraph:
    dot = graphviz.Digraph()
    dot.attr(rankdir="LR")

    tier_by_id = packages.set_index("package_id")["tier"].to_dict()
    name_by_id = packages.set_index("package_id")["name"].to_dict()

    visited = {root_id}
    frontier = [root_id]
    depth = 0
    edges_seen = set()

    while frontier and depth < max_depth:
        next_frontier = []
        for parent in frontier:
            children = edges[edges["parent_id"] == parent]
            for _, row in children.iterrows():
                child = row["child_id"]
                edge_key = (parent, child)
                if edge_key not in edges_seen:
                    edges_seen.add(edge_key)
                    style = "dashed" if row.get("cycle") else "solid"
                    dot.edge(parent, child, style=style, label=row.get("declared_range") or "")
                if child not in visited:
                    visited.add(child)
                    next_frontier.append(child)
        frontier = next_frontier
        depth += 1

    for node_id in visited:
        label = name_by_id.get(node_id, node_id)
        tier = tier_by_id.get(node_id)
        color = TIER_COLORS.get(tier, TIER_COLORS[None])
        penwidth = "3" if node_id == root_id else "1"
        dot.node(node_id, label=label, style="filled", fillcolor=color, fontcolor="white", penwidth=penwidth)

    return dot


st.title("OSS Supply Chain Risk Platform")
st.caption(
    "Dependency risk triage across npm, PyPI, and Maven — bus-factor, staleness, and known-vulnerability "
    "signals combined into one score. This is a triage signal, not ground truth."
)

packages = load_package_risk()
edges = load_edges()

if packages.empty:
    st.warning("No packages in the warehouse yet. Run the pipeline and `dbt run` first.")
    st.stop()

tab_list, tab_inspect = st.tabs(["Package list", "Package inspector"])

with tab_list:
    col1, col2, col3 = st.columns(3)
    with col1:
        ecosystems = st.multiselect(
            "Ecosystem", sorted(packages["ecosystem"].unique()), default=sorted(packages["ecosystem"].unique())
        )
    with col2:
        tiers = st.multiselect(
            "Risk tier",
            ["LOW", "MODERATE", "HIGH", "CRITICAL"],
            default=["LOW", "MODERATE", "HIGH", "CRITICAL"],
        )
    with col3:
        min_score = st.slider("Minimum total score", 0, 100, 0)

    filtered = packages[
        packages["ecosystem"].isin(ecosystems)
        & packages["tier"].isin(tiers)
        & (packages["total_score"] >= min_score)
    ].sort_values("total_score", ascending=False)

    st.subheader(f"{len(filtered)} package(s)")

    tier_counts = filtered["tier"].value_counts()
    st.bar_chart(tier_counts)

    st.dataframe(
        filtered[
            [
                "package_id",
                "ecosystem",
                "version",
                "tier",
                "total_score",
                "bus_factor_score",
                "staleness_score",
                "vulnerability_score",
                "vulnerability_count",
                "contributor_count",
                "github_archived",
                "unresolved",
            ]
        ],
        width="stretch",
        hide_index=True,
    )

with tab_inspect:
    selected = st.selectbox("Package", sorted(packages["package_id"].unique()))
    row = packages[packages["package_id"] == selected].iloc[0]

    left, right = st.columns([1, 2])

    with left:
        st.metric("Total risk score", f"{row['total_score']:.1f}", row["tier"])
        st.write(f"**Ecosystem:** {row['ecosystem']}")
        st.write(f"**Version:** {row['version']}")
        if pd.notna(row.get("repository_url")):
            st.write(f"**Repository:** {row['repository_url']}")
        if pd.notna(row.get("license")):
            st.write(f"**License:** {row['license']}")

        st.divider()
        st.write("**Score breakdown**")
        st.progress(min(int(row["bus_factor_score"]), 100), text=f"Bus factor: {row['bus_factor_score']:.1f}"
                    + (" (unknown/moderate default)" if row["bus_factor_unknown"] else ""))
        st.caption("Contributor count + commit concentration: how many people, and how concentrated in one person.")
        st.progress(min(int(row["staleness_score"]), 100), text=f"Staleness: {row['staleness_score']:.1f}"
                    + (" (unknown/moderate default)" if row["staleness_unknown"] else ""))
        st.caption("Time since last release/push, and whether the repo is archived.")
        st.progress(min(int(row["vulnerability_score"]), 100), text=f"Vulnerabilities: {row['vulnerability_score']:.1f}"
                    + (" (unknown/moderate default)" if row["vulnerability_unknown"] else ""))
        st.caption(f"{int(row['vulnerability_count']) if pd.notna(row['vulnerability_count']) else 'unknown'} known "
                   "vulnerability(ies) via OSV.dev.")

        if pd.notna(row.get("github_is_synthetic")) and row["github_is_synthetic"]:
            st.info("GitHub signals for this package are synthetic/offline placeholder data.")
        elif pd.isna(row.get("github_owner")):
            st.info("No GitHub repository could be resolved for this package.")

    with right:
        st.write("**Dependency tree** (colored by risk tier; dashed edge = cycle)")
        depth = st.slider("Tree depth", 1, 5, 3)
        tree = render_dependency_tree(selected, edges, packages, max_depth=depth)
        st.graphviz_chart(tree)
