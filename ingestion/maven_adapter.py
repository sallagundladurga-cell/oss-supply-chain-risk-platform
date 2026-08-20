"""Adapter for Maven Central.

Maven has no single JSON metadata endpoint like npm/PyPI. Two separate
services are needed:

  * search.maven.org/solrsearch/select - to resolve "latest version" for a
    groupId:artifactId coordinate.
  * repo1.maven.org/maven2/... - to fetch the actual POM XML for a
    resolved version, which is where dependencies live.

POM parsing is the hard part:

  * The XML root element is namespaced, and the namespace URI varies by
    POM schema version (http://maven.apache.org/POM/4.0.0 is standard, but
    older/odd POMs exist) - it must be read off the document itself rather
    than hardcoded, or ElementTree's tag-matching silently finds nothing.
  * Dependency versions are frequently property placeholders like
    "${guava.version}" rather than literal strings. Only *directly
    resolvable* placeholders (variable defined in this POM's own
    <properties> block, or self-referencing project.version) are resolved
    here - variables defined in a parent POM would require pulling and
    parsing the whole parent inheritance chain, which is out of scope for
    this project. Unresolved placeholders are kept verbatim and flagged
    so downstream consumers know not to trust them as a concrete version.
  * <dependencyManagement> deps are NOT included - those are version
    pins, not actual edges in the dependency graph. Only direct
    <dependencies> children count.
  * "test" and "provided" scoped, and optional=true, dependencies are
    excluded: they are not part of the transitive graph a consumer of
    this artifact inherits.
"""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from typing import Optional

import requests

from ingestion.common_schema import Dependency, PackageMetadata, PackageNotFoundError, RegistryError

MAVEN_SEARCH_URL = "https://search.maven.org/solrsearch/select"
MAVEN_REPO_URL = "https://repo1.maven.org/maven2/{group_path}/{artifact}/{version}/{artifact}-{version}.pom"
_TIMEOUT = 20
_EXCLUDED_SCOPES = {"test", "provided"}
_MAX_RETRIES = 3
# search.maven.org intermittently stalls requests carrying the default
# python-requests User-Agent; a browser-like one is noticeably more reliable.
_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; oss-supply-chain-risk-platform/1.0)"}


def fetch_package(name: str, version: Optional[str] = None) -> PackageMetadata:
    """Fetch and normalize Maven package metadata.

    `name` must be a "groupId:artifactId" coordinate, e.g. "com.google.guava:guava".
    If `version` is None, resolves to the latest version known to Maven Central search.
    """
    if ":" not in name:
        raise ValueError(f"maven: package name must be 'groupId:artifactId', got {name!r}")
    group_id, artifact_id = name.split(":", 1)

    resolved_version = version or _resolve_latest_version(group_id, artifact_id)
    pom_xml = _fetch_pom(group_id, artifact_id, resolved_version)
    root = ET.fromstring(pom_xml)
    ns = _detect_namespace(root)

    dependencies = _parse_dependencies(root, ns)

    return PackageMetadata(
        name=name,
        ecosystem="maven",
        version=resolved_version,
        dependencies=dependencies,
        repository_url=_find_text(root, ns, "scm/url"),
        homepage=_find_text(root, ns, "url"),
        license=_find_text(root, ns, "licenses/license/name"),
        description=_find_text(root, ns, "description"),
    )


def _resolve_latest_version(group_id: str, artifact_id: str) -> str:
    params = {
        "q": f"g:{group_id} AND a:{artifact_id}",
        "rows": 1,
        "wt": "json",
    }
    resp = _get_with_retry(MAVEN_SEARCH_URL, params=params)

    if resp.status_code != 200:
        raise RegistryError(f"maven: unexpected status {resp.status_code} searching {group_id}:{artifact_id}")

    docs = resp.json().get("response", {}).get("docs", [])
    if not docs:
        raise PackageNotFoundError(f"maven: no artifact found for {group_id}:{artifact_id}")

    latest = docs[0].get("latestVersion")
    if not latest:
        raise PackageNotFoundError(f"maven: {group_id}:{artifact_id} has no latestVersion")
    return latest


def _fetch_pom(group_id: str, artifact_id: str, version: str) -> str:
    group_path = group_id.replace(".", "/")
    url = MAVEN_REPO_URL.format(group_path=group_path, artifact=artifact_id, version=version)
    resp = _get_with_retry(url)

    if resp.status_code == 404:
        raise PackageNotFoundError(f"maven: POM not found for {group_id}:{artifact_id}:{version}")
    if resp.status_code != 200:
        raise RegistryError(f"maven: unexpected status {resp.status_code} fetching POM {url}")
    return resp.text


def _get_with_retry(url: str, params: Optional[dict] = None) -> requests.Response:
    last_exc: Optional[Exception] = None
    for attempt in range(_MAX_RETRIES):
        try:
            return requests.get(url, params=params, timeout=_TIMEOUT, headers=_HEADERS)
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < _MAX_RETRIES - 1:
                time.sleep(1.5 * (attempt + 1))
    raise RegistryError(f"maven: network error fetching {url} after {_MAX_RETRIES} attempts: {last_exc}") from last_exc


def _detect_namespace(root: ET.Element) -> str:
    """Return '{namespace}' prefix (possibly empty) as found on the root tag."""
    if root.tag.startswith("{"):
        uri = root.tag[1:].split("}", 1)[0]
        return f"{{{uri}}}"
    return ""


def _find_text(root: ET.Element, ns: str, path: str) -> Optional[str]:
    ns_path = "/".join(f"{ns}{segment}" for segment in path.split("/"))
    el = root.find(ns_path)
    if el is not None and el.text:
        return el.text.strip()
    return None


def _parse_properties(root: ET.Element, ns: str, self_version: Optional[str]) -> dict[str, str]:
    props: dict[str, str] = {}
    props_el = root.find(f"{ns}properties")
    if props_el is not None:
        for child in props_el:
            local_tag = child.tag.split("}", 1)[-1]
            if child.text:
                props[local_tag] = child.text.strip()

    if self_version:
        props.setdefault("project.version", self_version)
        props.setdefault("version", self_version)
    return props


def _resolve_placeholder(raw: str, props: dict[str, str]) -> tuple[str, bool]:
    """Return (resolved_or_raw_value, was_resolved)."""
    if not (raw.startswith("${") and raw.endswith("}")):
        return raw, True
    var_name = raw[2:-1]
    if var_name in props:
        return props[var_name], True
    return raw, False


def _parse_dependencies(root: ET.Element, ns: str) -> list[Dependency]:
    self_version = _find_text(root, ns, "version")
    props = _parse_properties(root, ns, self_version)

    deps_el = root.find(f"{ns}dependencies")
    if deps_el is None:
        return []

    dependencies: list[Dependency] = []
    for dep_el in deps_el.findall(f"{ns}dependency"):
        group = _child_text(dep_el, ns, "groupId")
        artifact = _child_text(dep_el, ns, "artifactId")
        if not group or not artifact:
            continue

        scope = (_child_text(dep_el, ns, "scope") or "compile").lower()
        optional = (_child_text(dep_el, ns, "optional") or "false").lower() == "true"
        if scope in _EXCLUDED_SCOPES or optional:
            continue

        raw_version = _child_text(dep_el, ns, "version") or "*"
        resolved, was_resolved = _resolve_placeholder(raw_version, props)
        version_range = resolved if was_resolved else f"unresolved:{resolved}"

        dependencies.append(
            Dependency(
                name=f"{group}:{artifact}",
                version_range=version_range,
                scope=scope,
            )
        )
    return dependencies


def _child_text(parent: ET.Element, ns: str, tag: str) -> Optional[str]:
    el = parent.find(f"{ns}{tag}")
    if el is not None and el.text:
        return el.text.strip()
    return None
