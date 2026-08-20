"""Common schema that every registry adapter (npm, PyPI, Maven) normalizes into.

Nothing downstream of ingestion (graph construction, risk scoring, the pipeline
CLI, the dbt staging models) should need to know which registry a package came
from. Each adapter's only job is to translate its registry's native response
shape into a `PackageMetadata` instance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass(frozen=True)
class Dependency:
    """A single declared dependency edge, as written by the parent package.

    `version_range` is kept as the raw, registry-native constraint string
    (e.g. "^4.18.2" for npm, ">=1.21.1,<3" for PyPI, "30.1-jre" for Maven)
    rather than being parsed into a structured range, because each
    ecosystem's range syntax is different (semver caret/tilde vs. PEP 440
    vs. Maven's bracket ranges) and the risk platform never needs to
    evaluate ranges — only to know that a dependency edge exists and what
    was declared for it.
    """

    name: str
    version_range: str
    scope: str = "runtime"  # e.g. "runtime", "dev", "test", "provided", "optional"


@dataclass
class PackageMetadata:
    """Normalized metadata for one resolved (name, version) of a package."""

    name: str
    ecosystem: str  # "npm" | "pypi" | "maven"
    version: str
    dependencies: list[Dependency] = field(default_factory=list)
    repository_url: Optional[str] = None
    homepage: Optional[str] = None
    license: Optional[str] = None
    description: Optional[str] = None
    fetched_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    is_synthetic: bool = False  # True when produced by an offline/synthetic fallback

    @property
    def package_id(self) -> str:
        """Stable identifier used as a graph node key, e.g. 'npm:express'."""
        return f"{self.ecosystem}:{self.name.lower()}"


class PackageNotFoundError(Exception):
    """Raised by an adapter when the registry has no such package/version."""


class RegistryError(Exception):
    """Raised on unexpected/non-404 failures talking to a registry."""
