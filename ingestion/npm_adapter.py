"""Adapter for the npm registry (https://registry.npmjs.org).

npm is the easy case: each version object in the registry document already
carries a clean `dependencies: {name: range}` mapping, so there's no
constraint-string parsing to do here (contrast with `pypi_adapter.py`,
which has to parse PEP 508 requirement strings by hand).
"""

from __future__ import annotations

from typing import Optional

import requests

from ingestion.common_schema import Dependency, PackageMetadata, PackageNotFoundError, RegistryError

NPM_REGISTRY_URL = "https://registry.npmjs.org/{name}"
_TIMEOUT = 15


def fetch_package(name: str, version: Optional[str] = None) -> PackageMetadata:
    """Fetch and normalize npm package metadata.

    If `version` is None, resolves to the package's `dist-tags.latest`.
    """
    url = NPM_REGISTRY_URL.format(name=name)
    try:
        resp = requests.get(url, timeout=_TIMEOUT, headers={"Accept": "application/json"})
    except requests.RequestException as exc:
        raise RegistryError(f"npm: network error fetching {name!r}: {exc}") from exc

    if resp.status_code == 404:
        raise PackageNotFoundError(f"npm: package {name!r} not found")
    if resp.status_code != 200:
        raise RegistryError(f"npm: unexpected status {resp.status_code} fetching {name!r}")

    data = resp.json()
    versions = data.get("versions", {})
    if not versions:
        raise PackageNotFoundError(f"npm: package {name!r} has no published versions")

    resolved_version = version or data.get("dist-tags", {}).get("latest")
    if resolved_version not in versions:
        raise PackageNotFoundError(
            f"npm: version {resolved_version!r} not found for package {name!r}"
        )

    version_doc = versions[resolved_version]

    dependencies = [
        Dependency(name=dep_name, version_range=dep_range, scope="runtime")
        for dep_name, dep_range in (version_doc.get("dependencies") or {}).items()
    ]

    return PackageMetadata(
        name=name,
        ecosystem="npm",
        version=resolved_version,
        dependencies=dependencies,
        repository_url=_extract_repository_url(version_doc),
        homepage=version_doc.get("homepage"),
        license=_extract_license(version_doc),
        description=version_doc.get("description"),
    )


def _extract_repository_url(version_doc: dict) -> Optional[str]:
    repo = version_doc.get("repository")
    if repo is None:
        return None
    if isinstance(repo, str):
        return repo
    if isinstance(repo, dict):
        return repo.get("url")
    return None


def _extract_license(version_doc: dict) -> Optional[str]:
    lic = version_doc.get("license")
    if isinstance(lic, str):
        return lic
    if isinstance(lic, dict):
        # Legacy npm license shape: {"type": "MIT", "url": "..."}
        return lic.get("type")
    licenses = version_doc.get("licenses")
    if isinstance(licenses, list) and licenses:
        first = licenses[0]
        return first.get("type") if isinstance(first, dict) else str(first)
    return None
