"""Discovery: enumerate public Python repositories to research.

Searches are partitioned by star tier (never excluding any) to beat the 1,000
result ceiling, restricted to ``language:python`` and recently pushed repos, and
deduplicated. Each candidate carries the signals needed for the contactability
gate: whether private vulnerability reporting is enabled, and a security-policy
URL when present.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Iterator, Optional

from .github import STAR_TIERS, GitHubClient


@dataclass
class Candidate:
    full_name: str
    clone_url: str
    default_branch: str
    forks: int
    stars: int
    pushed_at: str
    security_advisories: Optional[bool] = None  # None = unknown
    security_policy_url: Optional[str] = None
    contact_emails: list[str] = field(default_factory=list)

    @property
    def has_contact_channel(self) -> bool:
        return self.security_advisories is True or bool(self.contact_emails)

    def contact_skip_reason(self) -> Optional[str]:
        if self.security_advisories is True or self.contact_emails:
            return None
        if self.security_advisories is None:
            return "contactability-unknown"
        return "no-contact-channel"


def recent_pushed_query(days: int = 1) -> str:
    since = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)).strftime("%Y-%m-%d")
    return f"language:python pushed:>={since} archived:false"


def discover(client: GitHubClient, days: int = 1, limit: int = 200,
             tiers: tuple[str, ...] = STAR_TIERS) -> Iterator[Candidate]:
    """Yield unique Python-repo candidates, most-forked first within each tier."""
    base = recent_pushed_query(days)
    seen: set[str] = set()
    yielded = 0
    for tier in tiers:
        for item in client.search_repos(f"{base} {tier}"):
            name = item.get("full_name")
            if not name or name in seen:
                continue
            seen.add(name)
            yield Candidate(
                full_name=name,
                clone_url=item.get("clone_url", ""),
                default_branch=item.get("default_branch", "main"),
                forks=int(item.get("forks_count", 0)),
                stars=int(item.get("stargazers_count", 0)),
                pushed_at=item.get("pushed_at", ""),
            )
            yielded += 1
            if yielded >= limit:
                return
