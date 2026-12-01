"""The online pipeline: scan → prove → fix → report → evolve.

The testable core is :func:`process_checkout`, which runs the full verified-only
pipeline against one local checkout and returns the proven report plus the fix
recipes it learned. :func:`run_pass` wraps it with discovery, cloning, Satori
synchronization and recipe promotion for an autonomous pass.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from ..verify.finding import Finding, load_findings
from ..verify.fix import FixResult, find_and_prove_fix
from ..verify.outcome import Outcome
from ..verify.recipe import Book, StagedRecipe
from ..verify.runner import verify_findings

# A scan function maps a checkout dir to a `scan -f json` report dict.
ScanFn = Callable[[Path], dict]


@dataclass
class ProcessResult:
    repository: str
    revision: str
    verified: list[Outcome] = field(default_factory=list)
    fixes: list[FixResult] = field(default_factory=list)
    staged_recipes: list[StagedRecipe] = field(default_factory=list)
    scanned: int = 0

    @property
    def any_verified(self) -> bool:
        return bool(self.verified)

    def verified_report(self) -> dict:
        """A report carrying only the proven findings, for private Satori sync."""
        issues = []
        for o in self.verified:
            issues.append({
                "fingerprint": o.finding_fingerprint,
                "vuln_class": o.vuln_class,
                "decision": "publish_fixed" if self._has_fix(o) else "publish_unfixed",
                "reproduction": o.reproduction.to_dict() if o.reproduction else None,
            })
        return {"summary": {"verified": len(issues)}, "issues": issues}

    def _has_fix(self, o: Outcome) -> bool:
        return any(fr.proven and fr.candidate and
                   fr.candidate.recipe_id and o.finding_fingerprint and
                   (fr.example and fr.example.finding == o.finding_fingerprint)
                   for fr in self.fixes)


def scan_with_cli(checkout: Path, pyspector_bin: str = "pyspector",
                  severity: str = "HIGH") -> dict:
    """Run the real scanner and parse its JSON report.

    Writes the report to a file with ``-o`` so the CLI's ASCII banner (printed to
    stdout) cannot corrupt the JSON.
    """
    with tempfile.NamedTemporaryFile("r", suffix=".json", delete=False) as tf:
        out_path = tf.name
    try:
        subprocess.run(
            [pyspector_bin, "scan", str(checkout), "-f", "json", "-s", severity,
             "-o", out_path, "--msg=False"],
            capture_output=True, text=True,
        )
        return json.loads(Path(out_path).read_text())
    except (json.JSONDecodeError, OSError):
        return {"issues": []}
    finally:
        try:
            Path(out_path).unlink()
        except OSError:
            pass


def process_checkout(
    checkout: Path,
    repository: str,
    revision: str,
    scan_fn: ScanFn,
    book: Optional[Book] = None,
    do_fix: bool = True,
    python_bin: Optional[str] = None,
) -> ProcessResult:
    """Scan, dynamically prove, and fix one checkout. No network."""
    report = scan_fn(checkout)
    findings: list[Finding] = load_findings(report)
    result = ProcessResult(repository=repository, revision=revision, scanned=len(findings))

    outcomes = verify_findings(findings, checkout, python_bin=python_bin or __import__("sys").executable)
    by_fp = {f.fingerprint: f for f in findings if f.fingerprint}
    for outcome in outcomes:
        if not outcome.is_verified:
            continue
        result.verified.append(outcome)
        if do_fix and book is not None:
            finding = by_fp.get(outcome.finding_fingerprint)
            if finding is not None:
                fix = find_and_prove_fix(finding, checkout, book, python_bin=python_bin)
                result.fixes.append(fix)
                if fix.proven and fix.staged is not None:
                    result.staged_recipes.append(fix.staged)
    return result


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], capture_output=True, text=True)


def clone(candidate_clone_url: str, branch: str, dest: Path, depth: int = 1) -> tuple[bool, str]:
    res = _git("clone", "--depth", str(depth), "--branch", branch,
               candidate_clone_url, str(dest))
    if res.returncode != 0:
        return False, res.stderr.strip()
    head = _git("-C", str(dest), "rev-parse", "HEAD")
    return True, head.stdout.strip()


@dataclass
class OnlineOptions:
    corpus_root: Path
    evolve_root: Optional[Path] = None       # git repo to commit promoted recipes into
    recipe_scope: str = ".pyspector/fix-recipes"
    pyspector_bin: str = "pyspector"
    severity: str = "HIGH"
    days: int = 1
    limit: int = 50
    require_peer_review: bool = False
    require_contact_channel: bool = True
    sync_to_satori: bool = True
    push_recipes: bool = False
    # Durable, resumable state (dedup + blacklist). Defaults next to the corpus.
    state_file: Optional[Path] = None
    log: Callable[[str], None] = print


def run_pass(opts: OnlineOptions) -> dict:
    """One resumable autonomous pass. Returns a summary dict.

    Network/tooling heavy; each repository is isolated so one failure cannot abort
    the pass. Only dynamically proven (and, when enabled, peer-approved) findings
    are privately synchronized to Satori and only proven recipes are promoted.
    """
    from .contact import mine_contact
    from .discover import discover
    from .evolve import promote_staged, release
    from .github import GitHubClient
    from .peer_review import review_outcome
    from .satori import SatoriClient, sync_key as compute_sync_key
    from .state import OnlineState

    book = Book(opts.corpus_root)
    gh = GitHubClient()
    satori = SatoriClient()
    state_path = opts.state_file or (opts.corpus_root.parent / "online-state.json")
    state = OnlineState.load(state_path)
    summary = {"repos": 0, "verified": 0, "published": 0, "recipes_promoted": 0,
               "skipped": [], "resumed_duplicates": 0}
    all_staged: list[StagedRecipe] = []
    verdicts_by_fp: dict = {}  # finding fingerprint -> peer-review Verdict

    for cand in discover(gh, days=opts.days, limit=opts.limit):
        summary["repos"] += 1
        # Resume: a repository already reported on a prior pass is skipped.
        if state.is_blacklisted(cand.full_name):
            summary["skipped"].append({"repo": cand.full_name, "reason": "already-reported"})
            continue
        if opts.require_contact_channel:
            cand.security_advisories = gh.security_advisories_enabled(cand.full_name)
        work = Path(tempfile.mkdtemp(prefix="pyspx-online-"))
        checkout = work / "repo"
        try:
            ok, revision = clone(cand.clone_url, cand.default_branch, checkout)
            if not ok:
                summary["skipped"].append({"repo": cand.full_name, "reason": f"clone-failed: {revision}"})
                continue
            # Contact preflight: mine a channel from the checkout, then gate. A
            # repo with no PVR and no email is released before analysis.
            emails, policy = mine_contact(checkout)
            cand.contact_emails = emails
            if policy:
                cand.security_policy_url = (
                    f"https://github.com/{cand.full_name}/blob/{cand.default_branch}/{policy}"
                )
            if opts.require_contact_channel:
                reason = cand.contact_skip_reason()
                if reason:
                    summary["skipped"].append({"repo": cand.full_name, "reason": reason})
                    continue
            result = process_checkout(
                checkout, cand.full_name, revision,
                scan_fn=lambda c: scan_with_cli(c, opts.pyspector_bin, opts.severity),
                book=book,
            )
            summary["verified"] += len(result.verified)

            # Peer-review gate.
            publishable = result.verified
            if opts.require_peer_review:
                approved = []
                for o in result.verified:
                    verdict = review_outcome(o)
                    verdicts_by_fp[o.finding_fingerprint] = verdict
                    if verdict.publishable:
                        approved.append(o)
                publishable = approved

            if publishable and opts.sync_to_satori:
                report = result.verified_report()
                key = compute_sync_key(cand.full_name, revision, report.get("issues", []))
                if state.is_synced(key):
                    # Exact same proven evidence already reported — idempotent no-op.
                    summary["resumed_duplicates"] += 1
                else:
                    tags = {
                        "security_advisories": "enabled" if cand.security_advisories else "unknown",
                    }
                    if cand.contact_emails:
                        tags["repository_contact_emails"] = ",".join(cand.contact_emails)
                    if cand.security_policy_url:
                        tags["security_policy_url"] = cand.security_policy_url
                    sok, synced_key, out = satori.sync(report, cand.full_name, revision, tags)
                    if sok:
                        summary["published"] += len(publishable)
                        state.record_synced(synced_key, cand.full_name, revision, len(publishable))
                        state.blacklist_repo(cand.full_name)
                    else:
                        summary["skipped"].append({"repo": cand.full_name, "reason": f"satori-sync-failed: {out[:200]}"})

            all_staged.extend(result.staged_recipes)
            state.record_processed(cand.full_name, revision)
            state.save()  # persist after each repo so the pass is resumable
        except Exception as e:  # isolate per-repo failures
            summary["skipped"].append({"repo": cand.full_name, "reason": f"error: {e}"})
        finally:
            import shutil

            shutil.rmtree(work, ignore_errors=True)

    # Drain: promote recipes and cut a release. When peer review is required, a
    # recipe is promoted only with a matching publish_fixed verdict.
    for staged in all_staged:
        attestation = verdicts_by_fp.get(staged.source_fingerprint)
        pr = promote_staged(staged, book, attestation=attestation,
                            require_attestation=opts.require_peer_review)
        if pr.created:
            summary["recipes_promoted"] += 1
    if opts.evolve_root is not None and summary["recipes_promoted"]:
        rok, detail = release(opts.evolve_root, opts.recipe_scope, push=opts.push_recipes)
        summary["release"] = detail if rok else f"release-failed: {detail}"

    return summary
