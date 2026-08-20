-- One row per package_id with a resolvable GitHub repo, deduped to the
-- most recently observed signal snapshot.
select
    package_id,
    owner,
    repo,
    archived,
    contributor_count,
    last_activity_at,
    last_activity_source,
    stars,
    is_synthetic,
    fetch_error,
    run_id,
    ingested_at
from {{ source('raw', 'github_signals') }}
qualify row_number() over (partition by package_id order by ingested_at desc) = 1
