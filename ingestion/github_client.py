"""GitHub REST API client for repository health signals used by risk scoring.

Two things this pulls per repo:
  * contributors (login + contribution/commit count) -> bus-factor signal
  * archived flag + most recent release date (falling back to most recent
    push date if the repo has no releases) -> staleness signal

Auth: reads GITHUB_TOKEN from the environment (loaded from .env by the
caller). Unauthenticated requests are capped at 60/hour by GitHub; with a
token that rises to 5000/hour.

Offline mode: if `offline=True` is passed (or GITHUB_TOKEN-less live calls
turn out to be blocked in whatever environment this runs in), this returns
clearly-labeled synthetic data (`is_synthetic=True`) instead of failing the
whole pipeline, so graph/scoring/dbt/tests can all still be exercised
end-to-end without live GitHub access. See README for when this triggers.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import requests

GITHUB_API_URL = "https://api.github.com"
_TIMEOUT = 15


@dataclass
class Contributor:
    login: str
    contributions: int


@dataclass
class RepoSignals:
    owner: str
    repo: str
    archived: bool
    contributors: list[Contributor] = field(default_factory=list)
    last_activity_at: Optional[datetime] = None  # latest release date, else last push
    last_activity_source: str = "unknown"  # "release" | "push" | "unknown"
    stars: int = 0
    is_synthetic: bool = False
    fetch_error: Optional[str] = None


def _headers() -> dict:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_repo_signals(owner: str, repo: str, offline: bool = False) -> RepoSignals:
    if offline:
        return _synthetic_signals(owner, repo)

    headers = _headers()
    try:
        repo_resp = requests.get(f"{GITHUB_API_URL}/repos/{owner}/{repo}", headers=headers, timeout=_TIMEOUT)
    except requests.RequestException as exc:
        return RepoSignals(owner=owner, repo=repo, archived=False, fetch_error=str(exc))

    if repo_resp.status_code != 200:
        return RepoSignals(
            owner=owner,
            repo=repo,
            archived=False,
            fetch_error=f"GitHub API status {repo_resp.status_code} for {owner}/{repo}",
        )

    repo_data = repo_resp.json()
    archived = bool(repo_data.get("archived", False))
    stars = int(repo_data.get("stargazers_count", 0))

    contributors = _fetch_contributors(owner, repo, headers)
    last_activity_at, source = _fetch_last_activity(owner, repo, headers, repo_data)

    return RepoSignals(
        owner=owner,
        repo=repo,
        archived=archived,
        contributors=contributors,
        last_activity_at=last_activity_at,
        last_activity_source=source,
        stars=stars,
        is_synthetic=False,
    )


def _fetch_contributors(owner: str, repo: str, headers: dict) -> list[Contributor]:
    try:
        resp = requests.get(
            f"{GITHUB_API_URL}/repos/{owner}/{repo}/contributors",
            headers=headers,
            params={"per_page": 100, "anon": "false"},
            timeout=_TIMEOUT,
        )
    except requests.RequestException:
        return []
    if resp.status_code != 200:
        return []
    return [
        Contributor(login=c.get("login", "unknown"), contributions=int(c.get("contributions", 0)))
        for c in resp.json()
        if isinstance(c, dict)
    ]


def _fetch_last_activity(
    owner: str, repo: str, headers: dict, repo_data: dict
) -> tuple[Optional[datetime], str]:
    try:
        resp = requests.get(
            f"{GITHUB_API_URL}/repos/{owner}/{repo}/releases/latest", headers=headers, timeout=_TIMEOUT
        )
        if resp.status_code == 200:
            published_at = resp.json().get("published_at")
            if published_at:
                return _parse_iso(published_at), "release"
    except requests.RequestException:
        pass

    pushed_at = repo_data.get("pushed_at")
    if pushed_at:
        return _parse_iso(pushed_at), "push"

    return None, "unknown"


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _synthetic_signals(owner: str, repo: str) -> RepoSignals:
    return RepoSignals(
        owner=owner,
        repo=repo,
        archived=False,
        contributors=[
            Contributor(login="synthetic-maintainer-1", contributions=120),
            Contributor(login="synthetic-maintainer-2", contributions=40),
            Contributor(login="synthetic-maintainer-3", contributions=15),
        ],
        last_activity_at=datetime.now(timezone.utc),
        last_activity_source="synthetic",
        stars=0,
        is_synthetic=True,
    )
