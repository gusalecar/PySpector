"""Evolve: promote proven, anonymous fix recipes into the shared corpus.

A staged recipe (repository-neutral) is merged into the on-disk :class:`Book`,
its counters folded in. When a pass drains, the accumulated recipe deltas are
committed and tagged as one patch release — the mechanism by which a later run or
machine starts from the improved corpus. Promotion is gated the same way
JSSpector gates it: a staged recipe is only promoted after the exploit and fix
were proven (and, when enabled, peer-approved).
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..verify.recipe import Book, Recipe, StagedRecipe


@dataclass
class PromotionResult:
    recipe_id: str
    path: Optional[Path]
    created: bool
    reason: str = ""


def promote_staged(staged: StagedRecipe, book: Book, attestation=None,
                   require_attestation: bool = False) -> PromotionResult:
    """Merge a proven staged recipe into the corpus (idempotently by id).

    When *require_attestation* is set (peer review enabled), the recipe is only
    promoted if an independent peer-review verdict approved it: the verdict must
    be bound to the same finding fingerprint and carry ``publish_fixed`` (i.e. a
    real exploit AND a proven fix). This is the gate that stops a recipe reaching
    the shared corpus on the scanner's say-so alone.
    """
    if staged.recipe.proven < 1:
        return PromotionResult(staged.recipe.id, None, False, "recipe not proven")
    if require_attestation:
        if attestation is None:
            return PromotionResult(staged.recipe.id, None, False, "no peer-review attestation")
        fp = getattr(attestation, "fingerprint", None)
        if fp != staged.source_fingerprint:
            return PromotionResult(staged.recipe.id, None, False, "attestation fingerprint mismatch")
        if not getattr(attestation, "promotes_recipe", False):
            return PromotionResult(staged.recipe.id, None, False,
                                   "peer review did not approve a fix (decision != publish_fixed)")
    existing = {r.id: r for r in book.lookup(staged.recipe.vuln_class, limit=1000)}
    if staged.recipe.id in existing:
        cur = existing[staged.recipe.id]
        cur.proven += staged.recipe.proven
        cur.offered += max(1, staged.recipe.offered)
        cur.first_try += staged.recipe.first_try
        book.save(cur)  # overwrite with folded counters
        return PromotionResult(cur.id, book.root / "recipes" / cur.vuln_class / f"{cur.id}.json", False, "counters folded")
    path = book.save(staged.recipe)
    return PromotionResult(staged.recipe.id, path, True, "new recipe promoted")


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def release(root: Path, recipe_scope: str, message: str = "Evolve public fix recipes",
            tag: Optional[str] = None, push: bool = False) -> tuple[bool, str]:
    """Commit the promoted recipes and optionally tag + push a patch release.

    *recipe_scope* is the path (relative to *root*) that holds the corpus. Returns
    (ok, detail). Push is off by default — the caller opts in for autonomous
    evolution, matching ``--no-push`` semantics.
    """
    add = _git(root, "add", recipe_scope)
    if add.returncode != 0:
        return False, f"git add failed: {add.stderr.strip()}"
    status = _git(root, "status", "--porcelain", recipe_scope)
    if not status.stdout.strip():
        return True, "no recipe changes to release"
    commit = _git(root, "commit", "-m", message, "--", recipe_scope)
    if commit.returncode != 0:
        return False, f"git commit failed: {commit.stderr.strip()}"
    detail = "committed"
    if tag:
        t = _git(root, "tag", tag)
        if t.returncode != 0:
            return False, f"git tag failed: {t.stderr.strip()}"
        detail += f"; tagged {tag}"
    if push:
        p = _git(root, "push", "--follow-tags")
        if p.returncode != 0:
            return False, f"git push failed: {p.stderr.strip()}"
        detail += "; pushed"
    return True, detail
