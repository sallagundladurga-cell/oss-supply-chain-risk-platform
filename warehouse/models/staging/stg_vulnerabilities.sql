-- One row per (package_id, vuln_id), deduped to the most recently observed
-- occurrence of that advisory for that package.
select
    package_id,
    vuln_id,
    severity,
    summary,
    is_synthetic,
    run_id,
    ingested_at
from {{ source('raw', 'vulnerabilities') }}
qualify row_number() over (partition by package_id, vuln_id order by ingested_at desc) = 1
