"""Minimal GitHub REST/Search client over the standard library.

A small token pool spreads calls across whatever credentials are available
(``GITHUB_TOKENS``, ``GITHUB_TOKEN``, then ``gh auth token``). The search is
partitioned by star tier only to avoid the 1,000-result ceiling, never to exclude
any repository.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Iterator, Optional


API = "https://api.github.com"
# Star tiers partition the result set so none of the windows exceeds 1,000 hits.
STAR_TIERS = ("stars:>=100", "stars:10..99", "stars:1..9", "stars:0")


def discover_tokens() -> list[str]:
    tokens: list[str] = []
    multi = os.environ.get("GITHUB_TOKENS", "")
    tokens += [t.strip() for t in multi.replace(",", " ").split() if t.strip()]
    single = os.environ.get("GITHUB_TOKEN", "").strip()
    if single:
        tokens.append(single)
    if not tokens:
        try:
            out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10)
            if out.returncode == 0 and out.stdout.strip():
                tokens.append(out.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            pass
    # De-dup preserving order.
    seen: set[str] = set()
    return [t for t in tokens if not (t in seen or seen.add(t))]


@dataclass
class GitHubClient:
    tokens: list[str] = field(default_factory=discover_tokens)
    _next: int = 0

    def _token(self) -> Optional[str]:
        if not self.tokens:
            return None
        tok = self.tokens[self._next % len(self.tokens)]
        self._next += 1
        return tok

    def get(self, path: str, params: Optional[dict] = None, retries: int = 3) -> dict:
        url = API + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        for attempt in range(retries):
            req = urllib.request.Request(url)
            req.add_header("Accept", "application/vnd.github+json")
            req.add_header("User-Agent", "pyspector-online")
            tok = self._token()
            if tok:
                req.add_header("Authorization", f"Bearer {tok}")
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return json.loads(resp.read().decode())
            except urllib.error.HTTPError as e:
                # Respect secondary-rate-limit / abuse cooldowns.
                if e.code in (403, 429) and attempt < retries - 1:
                    reset = e.headers.get("Retry-After")
                    time.sleep(float(reset) if reset else 2 ** attempt)
                    continue
                raise
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt < retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise
        return {}

    def search_repos(self, query: str, per_page: int = 100, max_pages: int = 10) -> Iterator[dict]:
        for page in range(1, max_pages + 1):
            data = self.get("/search/repositories", {
                "q": query, "sort": "forks", "order": "desc",
                "per_page": per_page, "page": page,
            })
            items = data.get("items", [])
            if not items:
                return
            yield from items
            if len(items) < per_page:
                return

    def security_advisories_enabled(self, full_name: str) -> Optional[bool]:
        """Whether private vulnerability reporting is enabled, or None if unknown."""
        try:
            data = self.get(f"/repos/{full_name}/private-vulnerability-reporting")
            return bool(data.get("enabled"))
        except urllib.error.HTTPError:
            return None
