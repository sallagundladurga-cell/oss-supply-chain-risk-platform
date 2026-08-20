"""Entity resolution for GitHub repository URLs.

Registry metadata records repository URLs in a variety of shapes:

    git+https://github.com/expressjs/express.git
    git://github.com/expressjs/express.git
    git@github.com:expressjs/express.git
    https://github.com/expressjs/express
    https://github.com/expressjs/express.git
    https://github.com/expressjs/express/
    github.com/expressjs/express
    (missing entirely)

This module turns any of those into a clean (owner, repo) pair, or None if
the string doesn't reference GitHub at all (e.g. GitLab, Bitbucket, or a
bare SCM string npm sometimes stores like "expressjs/express").
"""

from __future__ import annotations

import re
from typing import Optional

_GITHUB_PATTERNS = [
    # git@github.com:owner/repo.git  (scp-style ssh)
    re.compile(r"^git@github\.com:(?P<owner>[^/]+)/(?P<repo>[^/]+?)(\.git)?/?$"),
    # https://github.com/owner/repo(.git)?  and git+https / git:// variants,
    # and bare "github.com/owner/repo"
    re.compile(
        r"^(?:git\+)?(?:https?|git|ssh)://(?:[^@/]+@)?github\.com/"
        r"(?P<owner>[^/]+)/(?P<repo>[^/]+?)(\.git)?/?$"
    ),
    re.compile(r"^(?:www\.)?github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+?)(\.git)?/?$"),
]


def parse_github_url(raw: Optional[str]) -> Optional[tuple[str, str]]:
    """Parse a registry-supplied repository URL into (owner, repo).

    Returns None if `raw` is missing, empty, or doesn't point at GitHub.
    """
    if not raw:
        return None

    candidate = raw.strip()
    if not candidate:
        return None

    # npm sometimes stores a bare "owner/repo" shorthand with no scheme.
    if re.match(r"^[\w.-]+/[\w.-]+$", candidate) and "github.com" not in candidate:
        owner, repo = candidate.split("/", 1)
        return owner, _strip_git_suffix(repo)

    for pattern in _GITHUB_PATTERNS:
        match = pattern.match(candidate)
        if match:
            owner = match.group("owner")
            repo = _strip_git_suffix(match.group("repo"))
            return owner, repo

    return None


def _strip_git_suffix(repo: str) -> str:
    return repo[:-4] if repo.endswith(".git") else repo
