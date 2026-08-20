"""Transitive dependency graph construction.

This is the module most worth getting right in the whole platform. A real
dependency tree resolved several levels deep is not a tree at all — it's a
directed graph with two properties that break a naive recursive fetch:

  * **Diamond dependencies**: the same package is pulled in by multiple
    parents (possibly at different declared version ranges). It must
    become ONE graph node with multiple incoming edges, and must only be
    *fetched* once — not once per parent.
  * **Cycles**: two packages can depend on each other, directly or
    transitively (this does happen in the wild, especially in npm-land).
    A naive recursive walk would recurse forever. Instead, the current
    traversal path (the chain of ancestors from the root to the node
    currently being expanded) is tracked; if a dependency points back at
    a node already on that path, it's recorded as a *cycle edge* and the
    walk does not recurse into it again.

Design notes:
  * A node is only ever fetched once, the first time it's encountered,
    regardless of how many parents later point at it (diamond handling).
  * A node's dependencies are only ever *expanded* (recursed into) once,
    the first time the walk finishes visiting it, via the `_expanded` set.
  * Depth is tracked per node as the shallowest depth at which it was
    first *reached*, for reporting purposes. Because this is a DFS (not
    BFS), a node's expand/truncate decision is made using the depth at
    which it was first *encountered*, which is not always the globally
    shallowest possible depth for that node — an accepted simplification
    for this project (documented here rather than silently glossed over).
  * Same-ecosystem assumption: a dependency of an npm package is always
    another npm package (same for PyPI/Maven) — registries don't mix
    ecosystems for their own dependency declarations, so `fetch_fn` only
    needs (name, ecosystem) with ecosystem fixed for the whole walk.
"""

from __future__ import annotations

from typing import Callable

import networkx as nx

from ingestion.common_schema import PackageMetadata

FetchFn = Callable[[str, str], PackageMetadata]

DEFAULT_MAX_DEPTH = 5


def package_node_id(name: str, ecosystem: str) -> str:
    return f"{ecosystem}:{name.lower()}"


def build_dependency_graph(
    root_name: str,
    root_ecosystem: str,
    fetch_fn: FetchFn,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> nx.DiGraph:
    """Build the transitive dependency graph rooted at (root_name, root_ecosystem).

    `fetch_fn(name, ecosystem) -> PackageMetadata` is injectable so this
    logic is fully unit-testable offline with a synthetic in-memory graph,
    without hitting any real registry (see tests/test_graph.py).

    Node attributes: name, ecosystem, version, depth, unresolved,
    truncated, is_synthetic, repository_url, license, fetch_error.
    Edge attributes: declared_range, scope, cycle.
    """
    graph = nx.DiGraph()
    deps_cache: dict[str, list] = {}
    expanded: set[str] = set()

    def add_node_if_new(name: str, ecosystem: str, depth: int) -> str:
        pid = package_node_id(name, ecosystem)
        if pid in graph.nodes:
            existing_depth = graph.nodes[pid]["depth"]
            graph.nodes[pid]["depth"] = min(existing_depth, depth)
            return pid

        try:
            meta: PackageMetadata = fetch_fn(name, ecosystem)
        except Exception as exc:  # noqa: BLE001 - any adapter/network failure is a valid "unresolved" state
            graph.add_node(
                pid,
                name=name,
                ecosystem=ecosystem,
                version=None,
                depth=depth,
                unresolved=True,
                truncated=False,
                is_synthetic=False,
                repository_url=None,
                license=None,
                fetch_error=str(exc),
            )
            return pid

        graph.add_node(
            pid,
            name=meta.name,
            ecosystem=meta.ecosystem,
            version=meta.version,
            depth=depth,
            unresolved=False,
            truncated=False,
            is_synthetic=meta.is_synthetic,
            repository_url=meta.repository_url,
            license=meta.license,
            fetch_error=None,
        )
        deps_cache[pid] = meta.dependencies
        return pid

    def expand(name: str, ecosystem: str, depth: int, path: frozenset[str]) -> None:
        pid = add_node_if_new(name, ecosystem, depth)
        node = graph.nodes[pid]

        if node["unresolved"]:
            return
        if depth >= max_depth:
            node["truncated"] = True
            return
        if pid in expanded:
            return
        expanded.add(pid)

        child_path = path | {pid}
        for dep in deps_cache.get(pid, []):
            child_pid = package_node_id(dep.name, ecosystem)
            is_cycle = child_pid in child_path

            if is_cycle:
                # child_pid is an ancestor already fully added to the
                # graph; just record the back-edge, don't recurse into it.
                graph.add_edge(pid, child_pid, declared_range=dep.version_range, scope=dep.scope, cycle=True)
                continue

            # Expand (and thereby properly create, with full attributes)
            # the child node BEFORE adding the edge to it - add_edge would
            # otherwise silently auto-create a bare, attribute-less node
            # for a not-yet-seen child, which add_node_if_new would then
            # mistake for an already-fetched node.
            expand(dep.name, ecosystem, depth + 1, child_path)
            graph.add_edge(pid, child_pid, declared_range=dep.version_range, scope=dep.scope, cycle=False)

    expand(root_name, root_ecosystem, 0, frozenset())
    return graph
