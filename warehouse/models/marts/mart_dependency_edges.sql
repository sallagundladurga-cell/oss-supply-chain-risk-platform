-- Dependency edge list joined with both endpoints' risk score, for the
-- dashboard's per-package dependency-tree view.
select
    e.parent_id,
    e.child_id,
    e.declared_range,
    e.scope,
    e.cycle,
    parent_risk.name as parent_name,
    parent_risk.total_score as parent_total_score,
    parent_risk.tier as parent_tier,
    child_risk.name as child_name,
    child_risk.total_score as child_total_score,
    child_risk.tier as child_tier
from {{ ref('stg_edges') }} e
left join {{ ref('mart_package_risk') }} parent_risk on e.parent_id = parent_risk.package_id
left join {{ ref('mart_package_risk') }} child_risk on e.child_id = child_risk.package_id
