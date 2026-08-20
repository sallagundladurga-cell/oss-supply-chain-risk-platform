-- One row per (parent_id, child_id) dependency edge, deduped to the most
-- recently observed declaration of that edge.
select
    parent_id,
    child_id,
    declared_range,
    scope,
    cycle,
    run_id,
    ingested_at
from {{ source('raw', 'edges') }}
qualify row_number() over (partition by parent_id, child_id order by ingested_at desc) = 1
