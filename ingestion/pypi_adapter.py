"""Adapter for the PyPI JSON API (https://pypi.org/pypi/<package>/json).

Unlike npm, PyPI does not hand back a clean name->range mapping. Its
`info.requires_dist` field is a flat list of PEP 508 requirement strings,
e.g.:

    "urllib3>=1.21.1,<3"
    "charset-normalizer<4,>=2 ; python_version >= \"3\""
    "PySocks!=1.5.7,>=1.5.6 ; extra == \"socks\""

These have to be parsed with `packaging.requirements.Requirement` to pull
apart the distribution name from its version specifier, and environment
markers have to be evaluated to decide whether a requirement is part of the
default install (markers referencing `extra == "..."` are optional-extra
requirements, not part of the base dependency tree, and are excluded here).
"""

from __future__ import annotations

from typing import Optional

import requests
from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement

from ingestion.common_schema import Dependency, PackageMetadata, PackageNotFoundError, RegistryError

PYPI_JSON_URL = "https://pypi.org/pypi/{name}/{version_segment}json"
_TIMEOUT = 15

# Base environment for marker evaluation: real interpreter/platform markers
# (python_version, sys_platform, ...) evaluate normally; `extra` defaults to
# "" so any marker requiring a specific extra evaluates False and is treated
# as an optional dependency, not a base runtime dependency.
_BASE_ENV = default_environment()
_BASE_ENV["extra"] = ""


def fetch_package(name: str, version: Optional[str] = None) -> PackageMetadata:
    """Fetch and normalize PyPI package metadata.

    If `version` is None, resolves to PyPI's current default (latest) release.
    """
    version_segment = f"{version}/" if version else ""
    url = PYPI_JSON_URL.format(name=name, version_segment=version_segment)
    try:
        resp = requests.get(url, timeout=_TIMEOUT, headers={"Accept": "application/json"})
    except requests.RequestException as exc:
        raise RegistryError(f"pypi: network error fetching {name!r}: {exc}") from exc

    if resp.status_code == 404:
        raise PackageNotFoundError(f"pypi: package {name!r} (version={version}) not found")
    if resp.status_code != 200:
        raise RegistryError(f"pypi: unexpected status {resp.status_code} fetching {name!r}")

    data = resp.json()
    info = data.get("info", {})
    resolved_version = info.get("version")
    if not resolved_version:
        raise PackageNotFoundError(f"pypi: package {name!r} has no resolvable version")

    dependencies = _parse_requires_dist(info.get("requires_dist") or [])

    return PackageMetadata(
        name=name,
        ecosystem="pypi",
        version=resolved_version,
        dependencies=dependencies,
        repository_url=_extract_repository_url(info),
        homepage=info.get("home_page"),
        license=info.get("license") or None,
        description=info.get("summary"),
    )


def _parse_requires_dist(requires_dist: list[str]) -> list[Dependency]:
    dependencies: list[Dependency] = []
    for raw in requires_dist:
        try:
            req = Requirement(raw)
        except InvalidRequirement:
            # Malformed metadata does occasionally show up on PyPI; skip
            # rather than fail the whole fetch over one bad line.
            continue

        is_extra_only = req.marker is not None and _marker_requires_extra(req.marker)
        if is_extra_only:
            try:
                if not req.marker.evaluate(_BASE_ENV):
                    continue
            except Exception:
                continue

        dependencies.append(
            Dependency(
                name=req.name,
                version_range=str(req.specifier) if req.specifier else "*",
                scope="runtime",
            )
        )
    return dependencies


def _marker_requires_extra(marker) -> bool:
    return "extra" in str(marker)


def _extract_repository_url(info: dict) -> Optional[str]:
    project_urls = info.get("project_urls") or {}
    # Prefer explicit "Source"/"Repository"/"Code"-style labels before
    # falling back to scanning all project_urls values for a GitHub link.
    preferred_labels = ("Source", "Source Code", "Repository", "Code", "GitHub")
    for label in preferred_labels:
        for key, value in project_urls.items():
            if key.strip().lower() == label.lower() and value:
                return value

    for value in project_urls.values():
        if value and "github.com" in value:
            return value

    home_page = info.get("home_page")
    if home_page and "github.com" in home_page:
        return home_page

    return None
