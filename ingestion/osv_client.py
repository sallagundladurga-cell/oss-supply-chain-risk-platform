"""OSV.dev vulnerability client (https://api.osv.dev/v1/query).

Free, open, no-auth-required vulnerability database covering npm, PyPI,
and Maven among other ecosystems. Given a package name + ecosystem +
version, returns the list of known vulnerability advisories that apply.

Offline mode: same contract as github_client - `offline=True` returns
clearly-labeled synthetic results (`is_synthetic=True`) so the pipeline
can run end-to-end without live network access to OSV.dev.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

import requests

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_TIMEOUT = 15

# OSV's ecosystem identifiers do not exactly match this project's internal
# ecosystem strings.
_ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "maven": "Maven",
}


@dataclass
class Vulnerability:
    id: str
    summary: Optional[str]
    severity: Optional[str]  # best-effort text severity, e.g. "HIGH", "CRITICAL", or None if unknown
    aliases: list[str] = field(default_factory=list)


@dataclass
class VulnerabilityReport:
    package_name: str
    ecosystem: str
    version: str
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    is_synthetic: bool = False
    fetch_error: Optional[str] = None


def query_vulnerabilities(
    package_name: str, ecosystem: str, version: str, offline: bool = False
) -> VulnerabilityReport:
    if offline:
        return _synthetic_report(package_name, ecosystem, version)

    osv_ecosystem = _ECOSYSTEM_MAP.get(ecosystem)
    if osv_ecosystem is None:
        return VulnerabilityReport(
            package_name=package_name,
            ecosystem=ecosystem,
            version=version,
            fetch_error=f"osv: unsupported ecosystem {ecosystem!r}",
        )

    body = {
        "package": {"name": package_name, "ecosystem": osv_ecosystem},
        "version": version,
    }
    try:
        resp = requests.post(OSV_QUERY_URL, json=body, timeout=_TIMEOUT)
    except requests.RequestException as exc:
        return VulnerabilityReport(
            package_name=package_name, ecosystem=ecosystem, version=version, fetch_error=str(exc)
        )

    if resp.status_code != 200:
        return VulnerabilityReport(
            package_name=package_name,
            ecosystem=ecosystem,
            version=version,
            fetch_error=f"osv: unexpected status {resp.status_code}",
        )

    vulns_raw = resp.json().get("vulns", [])
    vulnerabilities = [_parse_vuln(v) for v in vulns_raw]

    return VulnerabilityReport(
        package_name=package_name,
        ecosystem=ecosystem,
        version=version,
        vulnerabilities=vulnerabilities,
        is_synthetic=False,
    )


def _parse_vuln(raw: dict) -> Vulnerability:
    severity_text = None
    db_specific = raw.get("database_specific") or {}
    if isinstance(db_specific.get("severity"), str):
        severity_text = db_specific["severity"]
    else:
        # OSV's structured `severity` list carries CVSS vector strings, not
        # a bucketed label; take the first entry's type as a best-effort
        # indicator when no simpler database_specific label is present.
        severity_list = raw.get("severity") or []
        if severity_list and isinstance(severity_list[0], dict):
            severity_text = severity_list[0].get("type")

    return Vulnerability(
        id=raw.get("id", "UNKNOWN"),
        summary=raw.get("summary"),
        severity=severity_text,
        aliases=raw.get("aliases", []) or [],
    )


def _synthetic_report(package_name: str, ecosystem: str, version: str) -> VulnerabilityReport:
    return VulnerabilityReport(
        package_name=package_name,
        ecosystem=ecosystem,
        version=version,
        vulnerabilities=[],
        is_synthetic=True,
    )
