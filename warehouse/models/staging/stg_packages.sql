-- One row per package_id: the pipeline appends a new row every run (even
-- for a package already seen), so this dedupes to the most recently
-- ingested observation per package.
select
    package_id,
    ecosystem,
    name,
    version,
    repository_url,
    license,
    depth,
    unresolved,
    truncated,
    is_synthetic,
    fetch_error,
    run_id,
    ingested_at
from {{ source('raw', 'packages') }}
qualify row_number() over (partition by package_id order by ingested_at desc) = 1
