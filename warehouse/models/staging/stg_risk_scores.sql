-- One row per package_id, deduped to the most recently computed risk score.
select
    package_id,
    ecosystem,
    name,
    version,
    bus_factor_score,
    bus_factor_unknown,
    staleness_score,
    staleness_unknown,
    vulnerability_score,
    vulnerability_unknown,
    vulnerability_count,
    total_score,
    tier,
    weights_used,
    run_id,
    ingested_at
from {{ source('raw', 'risk_scores') }}
qualify row_number() over (partition by package_id order by ingested_at desc) = 1
