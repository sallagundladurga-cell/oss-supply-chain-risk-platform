"""Unit tests for graph/dependency_graph.py.

All tests use a synthetic, in-memory fetch function (`fake_registry` fixture
below) so the graph logic is fully testable offline, with zero network
calls. Each test also counts how many times the fetch function was called
per package, to prove that diamonds and cycles do not cause duplicate
fetches or infinite recursion.
"""

from __future__ import annotations

import pytest

from graph.dependency_graph import build_dependency_graph, package_node_id
from ingestion.common_schema import Dependency, PackageMetadata


class FakeRegistry:
    """An injectable fetch_fn backed by an in-memory dict of packages."""

    def __init__(self, packages: dict[str, PackageMetadata]):
        self.packages = packages
        self.fetch_calls: dict[str, int] = {}

    def __call__(self, name: str, ecosystem: str) -> PackageMetadata:
        key = package_node_id(name, ecosystem)
        self.fetch_calls[key] = self.fetch_calls.get(key, 0) + 1
        if key not in self.packages:
            raise KeyError(f"no such package in fake registry: {key}")
        return self.packages[key]

    def call_count(self, name: str, ecosystem: str) -> int:
        return self.fetch_calls.get(package_node_id(name, ecosystem), 0)


def _pkg(name: str, deps: list[tuple[str, str]] = ()) -> PackageMetadata:
    return PackageMetadata(
        name=name,
        ecosystem="npm",
        version="1.0.0",
        dependencies=[Dependency(name=dep_name, version_range=rng) for dep_name, rng in deps],
    )


def test_diamond_dependency_is_single_node_fetched_once():
    # A -> B -> D
    # A -> C -> D
    registry = FakeRegistry(
        {
            "npm:a": _pkg("a", [("b", "^1.0"), ("c", "^1.0")]),
            "npm:b": _pkg("b", [("d", "^1.0")]),
            "npm:c": _pkg("c", [("d", "^1.0")]),
            "npm:d": _pkg("d"),
        }
    )

    graph = build_dependency_graph("a", "npm", registry, max_depth=5)

    assert set(graph.nodes) == {"npm:a", "npm:b", "npm:c", "npm:d"}
    # D must be ONE node with two incoming edges, not duplicated.
    assert graph.in_degree("npm:d") == 2
    assert set(graph.predecessors("npm:d")) == {"npm:b", "npm:c"}
    # D must only have been fetched once, even though two parents reach it.
    assert registry.call_count("d", "npm") == 1
    assert not graph.nodes["npm:d"]["unresolved"]


def test_cycle_is_detected_and_does_not_recurse_forever():
    # A -> B -> C -> A  (cycle back to the root)
    registry = FakeRegistry(
        {
            "npm:a": _pkg("a", [("b", "^1.0")]),
            "npm:b": _pkg("b", [("c", "^1.0")]),
            "npm:c": _pkg("c", [("a", "^1.0")]),
        }
    )

    graph = build_dependency_graph("a", "npm", registry, max_depth=10)

    # Must terminate (pytest itself would hang/stack-overflow otherwise)
    # and must not create a duplicate "a" node - the cycle edge points
    # back at the existing root node.
    assert set(graph.nodes) == {"npm:a", "npm:b", "npm:c"}
    assert registry.call_count("a", "npm") == 1

    cycle_edge = graph.edges["npm:c", "npm:a"]
    assert cycle_edge["cycle"] is True
    # Non-cycle edges must not be mislabeled.
    assert graph.edges["npm:a", "npm:b"]["cycle"] is False
    assert graph.edges["npm:b", "npm:c"]["cycle"] is False


def test_self_dependency_cycle():
    registry = FakeRegistry({"npm:a": _pkg("a", [("a", "^1.0")])})

    graph = build_dependency_graph("a", "npm", registry, max_depth=5)

    assert set(graph.nodes) == {"npm:a"}
    assert graph.edges["npm:a", "npm:a"]["cycle"] is True
    assert registry.call_count("a", "npm") == 1


def test_max_depth_cutoff_stops_expansion_and_further_fetching():
    # Chain: a(depth0) -> b(depth1) -> c(depth2) -> d(depth3) -> e(depth4)
    registry = FakeRegistry(
        {
            "npm:a": _pkg("a", [("b", "^1.0")]),
            "npm:b": _pkg("b", [("c", "^1.0")]),
            "npm:c": _pkg("c", [("d", "^1.0")]),
            "npm:d": _pkg("d", [("e", "^1.0")]),
            "npm:e": _pkg("e"),
        }
    )

    graph = build_dependency_graph("a", "npm", registry, max_depth=2)

    # Nodes at depth 0, 1, 2 are fetched; d and e (depth 3, 4) are never
    # reached because expansion stops once max_depth is hit.
    assert set(graph.nodes) == {"npm:a", "npm:b", "npm:c"}
    assert graph.nodes["npm:c"]["truncated"] is True
    assert graph.nodes["npm:a"]["truncated"] is False
    assert graph.nodes["npm:b"]["truncated"] is False
    assert registry.call_count("d", "npm") == 0
    assert registry.call_count("e", "npm") == 0


def test_max_depth_zero_returns_only_root():
    registry = FakeRegistry(
        {
            "npm:a": _pkg("a", [("b", "^1.0")]),
            "npm:b": _pkg("b"),
        }
    )

    graph = build_dependency_graph("a", "npm", registry, max_depth=0)

    assert set(graph.nodes) == {"npm:a"}
    assert graph.nodes["npm:a"]["truncated"] is True
    assert registry.call_count("b", "npm") == 0


def test_unresolved_dependency_does_not_crash_the_walk():
    # b's dependency on "missing" cannot be fetched (not in the fake registry).
    registry = FakeRegistry(
        {
            "npm:a": _pkg("a", [("b", "^1.0")]),
            "npm:b": _pkg("b", [("missing", "^1.0"), ("c", "^1.0")]),
            "npm:c": _pkg("c"),
        }
    )

    graph = build_dependency_graph("a", "npm", registry, max_depth=5)

    assert set(graph.nodes) == {"npm:a", "npm:b", "npm:missing", "npm:c"}
    assert graph.nodes["npm:missing"]["unresolved"] is True
    assert graph.nodes["npm:missing"]["fetch_error"]
    # The walk continues past the unresolved dependency to sibling "c".
    assert graph.nodes["npm:c"]["unresolved"] is False


def test_diamond_with_partial_overlap_preserves_distinct_edge_metadata():
    # A -> B (declares D ^1.0)
    # A -> C (declares D ^2.0)
    # Different declared ranges for the same transitive package - both
    # edges must be preserved with their own declared_range.
    registry = FakeRegistry(
        {
            "npm:a": _pkg("a", [("b", "*"), ("c", "*")]),
            "npm:b": _pkg("b", [("d", "^1.0")]),
            "npm:c": _pkg("c", [("d", "^2.0")]),
            "npm:d": _pkg("d"),
        }
    )

    graph = build_dependency_graph("a", "npm", registry, max_depth=5)

    assert graph.edges["npm:b", "npm:d"]["declared_range"] == "^1.0"
    assert graph.edges["npm:c", "npm:d"]["declared_range"] == "^2.0"
    assert registry.call_count("d", "npm") == 1


def test_root_depth_is_zero_and_children_increment():
    registry = FakeRegistry(
        {
            "npm:a": _pkg("a", [("b", "*")]),
            "npm:b": _pkg("b", [("c", "*")]),
            "npm:c": _pkg("c"),
        }
    )

    graph = build_dependency_graph("a", "npm", registry, max_depth=5)

    assert graph.nodes["npm:a"]["depth"] == 0
    assert graph.nodes["npm:b"]["depth"] == 1
    assert graph.nodes["npm:c"]["depth"] == 2
