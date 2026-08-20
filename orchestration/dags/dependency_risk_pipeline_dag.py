"""Airflow DAG: daily ingestion -> graph-build -> scoring -> dbt-run.

NOT executed as part of this build - no Airflow scheduler was run live for
this project (see the top-level README's "What actually ran" section for
why, and exactly what was run instead). This file defines a DAG against
the current Airflow TaskFlow API (2.8+ / 3.x), syntactically and
semantically valid, ready to drop into a real Airflow `dags/` folder.

Each root package gets its own `ingest_graph_and_score` task (they're
independent and safe to run in parallel - each only appends to the shared
raw CSVs, per pipeline.py's accumulate-don't-overwrite design). All of them
must finish before `dbt run` builds the warehouse from the latest raw data,
and `dbt test` gates on that succeeding.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from airflow.decorators import dag, task
from airflow.operators.bash import BashOperator

# Deployment-specific: where this repo is checked out on the Airflow worker.
PROJECT_ROOT = "/opt/oss-supply-chain-risk-platform"

# The set of root packages tracked by this pipeline. In a real deployment
# this would likely be sourced from an internal SBOM/inventory system
# rather than hardcoded, but a fixed list is a reasonable starting point.
ROOT_PACKAGES = [
    ("npm", "express"),
    ("pypi", "requests"),
    ("maven", "com.google.guava:guava"),
]

default_args = {
    "owner": "data-platform",
    "retries": 2,
    "retry_delay": timedelta(minutes=5),
}


@dag(
    dag_id="oss_supply_chain_risk_daily",
    description="Daily ingestion, dependency graph construction, risk scoring, and dbt build",
    schedule="@daily",
    start_date=datetime(2026, 1, 1),
    catchup=False,
    default_args=default_args,
    tags=["supply-chain", "risk", "sbom", "cra"],
)
def oss_supply_chain_risk_daily():
    @task
    def ingest_graph_and_score(ecosystem: str, package: str) -> None:
        """Build the dependency graph for one root package, score every
        node, and append the results to data/raw/ (see pipeline.run_pipeline)."""
        import sys

        sys.path.insert(0, PROJECT_ROOT)
        from pipeline import run_pipeline

        run_pipeline(package, ecosystem, offline=False)

    scoring_tasks = [
        ingest_graph_and_score.override(task_id=f"score_{eco}_{pkg.replace(':', '_').replace('.', '_')}")(
            eco, pkg
        )
        for eco, pkg in ROOT_PACKAGES
    ]

    dbt_run = BashOperator(
        task_id="dbt_run",
        bash_command=f"cd {PROJECT_ROOT}/warehouse && DBT_PROFILES_DIR=. dbt run",
    )

    dbt_test = BashOperator(
        task_id="dbt_test",
        bash_command=f"cd {PROJECT_ROOT}/warehouse && DBT_PROFILES_DIR=. dbt test",
    )

    scoring_tasks >> dbt_run >> dbt_test


oss_supply_chain_risk_daily()
