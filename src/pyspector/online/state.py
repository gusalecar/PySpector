"""Durable, resumable state for an online pass.

Persists what the pass has already done so a re-run is idempotent:

* ``synced`` — every sync key already uploaded to Satori (and its confirmed
  status), so the same proven evidence is never reported twice.
* ``blacklist`` — repositories already handled, so discovery skips them on a
  later pass.
* ``processed`` — repository@revision pairs already analyzed.

State is written atomically (temp file + ``os.replace``) so an interruption can
never leave a half-written file; a re-run resumes from the last good state.
"""
from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class OnlineState:
    path: Path
    synced: dict[str, dict] = field(default_factory=dict)      # sync_key -> record
    blacklist: set[str] = field(default_factory=set)            # repo full names
    processed: set[str] = field(default_factory=set)            # "repo@rev"

    # ── persistence ──────────────────────────────────────────────────────────

    @classmethod
    def load(cls, path: Path) -> "OnlineState":
        path = Path(path)
        if not path.exists():
            return cls(path=path)
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return cls(path=path)
        return cls(
            path=path,
            synced=dict(data.get("synced", {})),
            blacklist=set(data.get("blacklist", [])),
            processed=set(data.get("processed", [])),
        )

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({
            "synced": self.synced,
            "blacklist": sorted(self.blacklist),
            "processed": sorted(self.processed),
        }, indent=2)
        # Atomic write: never leave a partially-written state file.
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(payload)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ── queries / updates ────────────────────────────────────────────────────

    def is_blacklisted(self, repo: str) -> bool:
        return repo.casefold() in {r.casefold() for r in self.blacklist}

    def is_synced(self, sync_key: str) -> bool:
        return sync_key in self.synced

    def record_processed(self, repo: str, revision: str) -> None:
        self.processed.add(f"{repo}@{revision}")

    def was_processed(self, repo: str, revision: str) -> bool:
        return f"{repo}@{revision}" in self.processed

    def record_synced(self, sync_key: str, repo: str, revision: str,
                      count: int, status: str = "synced") -> None:
        self.synced[sync_key] = {
            "repo": repo, "revision": revision, "count": count, "status": status,
        }

    def blacklist_repo(self, repo: str) -> None:
        self.blacklist.add(repo)
