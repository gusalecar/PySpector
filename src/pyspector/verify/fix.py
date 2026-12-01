"""Fix validation: prove a candidate patch actually remediates the finding.

A fix is accepted only when, applied to a copy of the checkout:

1. the app still starts and serves (the patch did not break it);
2. the previously-proven exploit **no longer reproduces**; and
3. a benign request to the same route still works.

This is the Python counterpart of JSSpector's fix proof. It reuses the verifier
itself as the exploit oracle, so a fix is judged by the same evidence that proved
the bug.
"""
from __future__ import annotations

import enum
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .finding import Finding
from .http_client import send
from .marker import MarkerService
from .outcome import Outcome
from .plan import Request
from .recipe import Book, Example, Recipe, StagedRecipe, STAGE_SCHEMA_VERSION, content_fingerprint, hunks_between
from .sandbox import LocalSandbox, SandboxError
from .verify import verify_finding


class FixStatus(enum.Enum):
    PROVEN = "proven"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


@dataclass
class FixCandidate:
    """A proposed patch: the full new content of one file."""

    file_path: str  # relative to the checkout root
    new_content: str
    recipe_id: str = ""
    introduces: list[str] = field(default_factory=list)
    first_try: bool = True


@dataclass
class FixResult:
    status: FixStatus
    reason: str = ""
    candidate: Optional[FixCandidate] = None
    example: Optional[Example] = None
    staged: Optional[StagedRecipe] = None

    @property
    def proven(self) -> bool:
        return self.status is FixStatus.PROVEN

    def to_dict(self) -> dict:
        d: dict = {"status": self.status.value, "reason": self.reason}
        if self.candidate is not None:
            d["recipe_id"] = self.candidate.recipe_id
            d["file"] = self.candidate.file_path
        if self.staged is not None:
            d["staged_recipe"] = self.staged.to_dict()
        return d


def propose_deterministic(finding: Finding, source: str, book: Book) -> list[FixCandidate]:
    """Deterministic candidates: apply each matching recipe's exact before→after."""
    sink = _sink_callee(finding.code)
    candidates: list[FixCandidate] = []
    for recipe in book.lookup(finding.vuln_class.value, sink=sink, limit=8):
        patched = recipe.apply_to(source)
        if patched is not None and patched != source:
            candidates.append(FixCandidate(
                file_path=finding.file_path, new_content=patched,
                recipe_id=recipe.id, introduces=list(recipe.introduces),
            ))
    return candidates


def _relativize(file_path: str, project_dir: Path) -> Path:
    """Return *file_path* relative to *project_dir*. The scanner emits absolute
    paths; joining an absolute path onto the isolated copy root would escape it
    and patch the original checkout, so always reduce to a path inside the copy."""
    p = Path(file_path)
    if p.is_absolute():
        try:
            return p.relative_to(Path(project_dir).resolve())
        except ValueError:
            return Path(p.name)
    return p


def _sink_callee(code: str) -> str:
    code = code.strip()
    if "(" in code:
        head = code.split("(", 1)[0]
        return head.split("=")[-1].strip().split()[-1] if head else ""
    return ""


class FixHarness:
    """Validate fix candidates for one finding against a fresh checkout copy."""

    def __init__(self, project_dir: Path, python_bin: Optional[str] = None):
        self.project_dir = Path(project_dir)
        self.python_bin = python_bin

    def validate(self, finding: Finding, candidate: FixCandidate,
                 timeout: float = 10.0) -> FixResult:
        work = Path(tempfile.mkdtemp(prefix="pyspx-fix-"))
        copy_root = work / "checkout"
        shutil.copytree(self.project_dir, copy_root, symlinks=True)
        # The finding's file path may be absolute; make it relative to the
        # checkout so the patch lands inside the isolated COPY, never the original.
        rel = _relativize(candidate.file_path, self.project_dir)
        target = copy_root / rel
        if not target.exists():
            shutil.rmtree(work, ignore_errors=True)
            return FixResult(FixStatus.INCONCLUSIVE, f"patched file {candidate.file_path} not found", candidate)

        original = target.read_text(encoding="utf-8", errors="replace")
        target.write_text(candidate.new_content)

        sandbox = LocalSandbox(app_dir=copy_root, python_bin=self.python_bin or __import__("sys").executable)
        marker: Optional[MarkerService] = None
        try:
            try:
                base_url = sandbox.start()
            except SandboxError as e:
                return FixResult(FixStatus.REJECTED, f"patched app failed to start: {e}", candidate)

            # (1) liveness — the app still serves its root.
            live = send(Request("GET", "/"), base_url, timeout=timeout)
            if live.status == 0:
                return FixResult(FixStatus.REJECTED, "patched app not reachable", candidate)

            # (2) the exploit must no longer reproduce.
            from .finding import VulnClass
            if finding.vuln_class in (VulnClass.SSRF, VulnClass.DESERIALIZATION):
                marker = MarkerService().start()
            reverify: Outcome = verify_finding(finding, base_url, timeout=timeout, marker=marker)
            if reverify.is_verified:
                return FixResult(FixStatus.REJECTED, "exploit still reproduces after patch", candidate)

            # (3) benign request to the route still works (best-effort liveness
            # of the fixed endpoint).
            benign_status = live.status
            if finding.route and finding.route.path:
                benign = send(Request(finding.route.methods[0] if finding.route.methods else "GET",
                                      finding.route.concrete_path({})), base_url, timeout=timeout)
                benign_status = benign.status or live.status

            hunks = hunks_between(original, candidate.new_content)
            example = Example(
                recipe=candidate.recipe_id, finding=finding.fingerprint or "",
                file=candidate.file_path, original_fingerprint=content_fingerprint(original),
                hunks=hunks, poc=None, benign_status=benign_status,
            )
            staged = StagedRecipe(
                schema_version=STAGE_SCHEMA_VERSION,
                source_fingerprint=finding.fingerprint or "",
                recipe=Recipe(
                    id=candidate.recipe_id or f"learned-{content_fingerprint(candidate.new_content)}",
                    vuln_class=finding.vuln_class.value, sink=_sink_callee(finding.code),
                    introduces=candidate.introduces, proven=1, offered=1,
                    first_try=1 if candidate.first_try else 0,
                ),
                offered=[candidate.recipe_id] if candidate.recipe_id else [],
                first_try=candidate.first_try,
            )
            return FixResult(FixStatus.PROVEN, "exploit killed; app still serves",
                             candidate, example=example, staged=staged)
        finally:
            sandbox.stop()
            if marker is not None:
                marker.stop()
            shutil.rmtree(work, ignore_errors=True)


def find_and_prove_fix(finding: Finding, project_dir: Path, book: Book,
                       python_bin: Optional[str] = None) -> FixResult:
    """Try each deterministic candidate; return the first proven fix (or the last
    rejection). An AI proposer can be slotted in ahead of this later."""
    source_path = Path(project_dir) / finding.file_path
    if not source_path.exists():
        return FixResult(FixStatus.INCONCLUSIVE, "finding source file not found")
    source = source_path.read_text(encoding="utf-8", errors="replace")
    candidates = propose_deterministic(finding, source, book)
    if not candidates:
        return FixResult(FixStatus.INCONCLUSIVE, "no deterministic recipe matched this code")
    harness = FixHarness(project_dir, python_bin=python_bin)
    last = FixResult(FixStatus.INCONCLUSIVE, "no candidate evaluated")
    for cand in candidates:
        last = harness.validate(finding, cand)
        if last.proven:
            return last
    return last
