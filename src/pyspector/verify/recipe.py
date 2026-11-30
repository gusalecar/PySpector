"""Fix recipes: reusable, repository-neutral patterns that remediate a class.

A :class:`Recipe` is a before→after transformation plus the API tokens it
introduces (``subprocess``, ``shell=False``, ``literal_eval`` …). Recipes are
scored by how often they produce a *proven* fix (one that kills the exploit while
keeping the app working), so the best patterns surface first. A proven fix is
recorded as an :class:`Example` and can be *replayed* deterministically on
identical file content without any model.

This mirrors JSSpector's ``recipes.rs`` corpus, translated to Python sinks.
"""
from __future__ import annotations

import difflib
import hashlib
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional


STAGE_SCHEMA_VERSION = 1


@dataclass
class Hunk:
    """A contiguous edit: 1-based *line* where *old* lines become *new* lines."""

    line: int
    old: list[str]
    new: list[str]


@dataclass
class Recipe:
    id: str
    vuln_class: str
    sink: str = ""  # callee this applies to, or "" for any sink of the class
    introduces: list[str] = field(default_factory=list)
    note: Optional[str] = None
    before: str = ""
    after: str = ""
    proven: int = 0
    offered: int = 0
    first_try: int = 0

    def rate(self) -> float:
        return self.proven / self.offered if self.offered else 0.0

    def to_dict(self) -> dict:
        d = {
            "id": self.id,
            "class": self.vuln_class,
            "sink": self.sink,
            "introduces": self.introduces,
            "note": self.note,
            "before": self.before,
            "after": self.after,
            "proven": self.proven,
            "offered": self.offered,
            "first_try": self.first_try,
        }
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Recipe":
        return cls(
            id=d["id"],
            vuln_class=d.get("class", d.get("vuln_class", "")),
            sink=d.get("sink", ""),
            introduces=list(d.get("introduces", [])),
            note=d.get("note"),
            before=d.get("before", ""),
            after=d.get("after", ""),
            proven=int(d.get("proven", 0)),
            offered=int(d.get("offered", 0)),
            first_try=int(d.get("first_try", 0)),
        )

    def apply_to(self, content: str) -> Optional[str]:
        """Deterministically apply this recipe's before→after to *content*.

        Returns the patched content, or None when the exact `before` text is not
        present (so replay is only ever an exact, safe substitution)."""
        if not self.before or self.before not in content:
            return None
        return content.replace(self.before, self.after, 1)


@dataclass
class Example:
    """A proven fix, replayable on identical file content."""

    recipe: str
    finding: str
    file: str
    original_fingerprint: str
    hunks: list[Hunk]
    poc: Optional[str]
    benign_status: int

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def content_fingerprint(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()[:16]


def hunks_between(original: str, patched: str) -> list[Hunk]:
    """Derive contiguous hunks from two versions of a file (for recording)."""
    o = original.splitlines()
    p = patched.splitlines()
    out: list[Hunk] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, o, p).get_opcodes():
        if tag == "equal":
            continue
        out.append(Hunk(line=i1 + 1, old=o[i1:i2], new=p[j1:j2]))
    return out


@dataclass
class StagedRecipe:
    """An anonymous, repo-neutral recipe delta awaiting peer-review promotion.

    Deliberately carries neither the repository nor the changed file — only the
    small corpus update. The exact diff and provenance stay in the private
    verification report.
    """

    schema_version: int
    source_fingerprint: str
    recipe: Recipe
    offered: list[str] = field(default_factory=list)
    first_try: bool = False

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "source_fingerprint": self.source_fingerprint,
            "recipe": self.recipe.to_dict(),
            "offered": self.offered,
            "first_try": self.first_try,
        }


class Book:
    """The recipe corpus on disk: ``<root>/recipes/<class>/<id>.json``."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self._recipes: dict[str, list[Recipe]] = {}
        self._load()

    def _load(self) -> None:
        recipes_dir = self.root / "recipes"
        if not recipes_dir.is_dir():
            return
        for class_dir in recipes_dir.iterdir():
            if not class_dir.is_dir():
                continue
            for jf in class_dir.glob("*.json"):
                try:
                    r = Recipe.from_dict(json.loads(jf.read_text()))
                    self._recipes.setdefault(r.vuln_class, []).append(r)
                except (json.JSONDecodeError, KeyError):
                    continue

    def lookup(self, vuln_class: str, sink: str = "", limit: int = 5) -> list[Recipe]:
        """Best recipes for a class, same-sink first, then by success rate."""
        from .seeds import seed_recipes

        pool = list(self._recipes.get(vuln_class, []))
        pool += [r for r in seed_recipes() if r.vuln_class == vuln_class]
        pool.sort(key=lambda r: (r.sink != sink and r.sink != "", -r.rate(), -r.proven, r.id))
        # De-dup by id, keep order.
        seen: set[str] = set()
        out: list[Recipe] = []
        for r in pool:
            if r.id in seen:
                continue
            seen.add(r.id)
            out.append(r)
        return out[:limit]

    def save(self, recipe: Recipe) -> Path:
        d = self.root / "recipes" / recipe.vuln_class
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{recipe.id}.json"
        path.write_text(json.dumps(recipe.to_dict(), indent=2))
        self._recipes.setdefault(recipe.vuln_class, []).append(recipe)
        return path
