-- Analysis-ready, one-row-per-package risk table: registry metadata +
-- GitHub health signals + the final weighted risk score, joined together.
select
    p.package_id,
    p.ecosystem,
    p.name,
    p.version,
    p.repository_url,
    p.license,
    p.depth,
    p.unresolved,
    p.truncated,
    p.is_synthetic as package_is_synthetic,

    g.owner as github_owner,
    g.repo as github_repo,
    g.archived as github_archived,
    g.contributor_count,
    g.last_activity_at,
    g.last_activity_source,
    g.stars,
    g.is_synthetic as github_is_synthetic,

    r.bus_factor_score,
    r.bus_factor_unknown,
    r.staleness_score,
    r.staleness_unknown,
    r.vulnerability_score,
    r.vulnerability_unknown,
    r.vulnerability_count,
    r.total_score,
    r.tier,
    r.weights_used,
    r.ingested_at as risk_scored_at
from {{ ref('stg_packages') }} p
left join {{ ref('stg_github_signals') }} g on p.package_id = g.package_id
left join {{ ref('stg_risk_scores') }} r on p.package_id = r.package_id
