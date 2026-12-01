"""Tests for the online/evolve pipeline.

Network-touching pieces (GitHub, Satori, git push) are exercised through injected
runners / fake clients, so the suite is hermetic. The full scan→prove→fix→stage
pipeline is run for real against a local vulnerable Flask app.
"""
import json
import subprocess
import textwrap
from pathlib import Path

import pytest

from pyspector.online.satori import SatoriClient, sync_key
from pyspector.online.discover import Candidate, discover, recent_pushed_query
from pyspector.online.evolve import promote_staged, release
from pyspector.online.controller import process_checkout
from pyspector.verify.recipe import Book, Recipe, StagedRecipe, STAGE_SCHEMA_VERSION


# ── Satori ───────────────────────────────────────────────────────────────────

def test_sync_key_is_stable_and_order_independent():
    f1 = {"fingerprint": "b", "decision": "publish_fixed"}
    f2 = {"fingerprint": "a", "decision": "publish_unfixed"}
    k1 = sync_key("Owner/Repo", "abc123", [f1, f2])
    k2 = sync_key("owner/repo", "abc123", [f2, f1])  # reordered + different case
    assert k1 == k2  # casefold + fingerprint sort
    assert sync_key("owner/repo", "different", [f1, f2]) != k1


def test_satori_upload_argv_carries_identity_tags():
    c = SatoriClient()
    argv = c.upload_argv(Path("/tmp/stage"), "owner/repo", "rev1", "KEY123",
                         tags={"repository_contact_emails": "sec@x.io", "security_advisories": "enabled"})
    assert "--visibility" in argv and "private" in argv
    assert argv[argv.index("--tag") :].count("--tag") >= 5
    joined = " ".join(argv)
    assert "sync_key KEY123" in joined
    assert "repository_contact_emails sec@x.io" in joined
    assert argv[-1] == "--sync"


def test_satori_build_stage_has_shim_and_report(tmp_path):
    c = SatoriClient()
    stage = c.build_stage({"issues": [{"rule_id": "X"}]}, tmp_path / "s")
    assert (stage / "report.json").exists()
    assert (stage / "pyspector").exists()
    assert "pyspector scan --format json" in (stage / ".satori.yml").read_text()


def test_satori_sync_uses_injected_runner(tmp_path):
    calls = []

    def fake_run(argv):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout='{"report_id": "r1"}', stderr="")

    c = SatoriClient(run=fake_run)
    ok, key, out = c.sync({"issues": [{"fingerprint": "a"}]}, "owner/repo", "rev", tags={"x": "y"})
    assert ok and key
    assert any("local" in a for a in calls[0])


def test_satori_write_probe_creates_then_deletes(tmp_path):
    seq = [
        subprocess.CompletedProcess([], 0, stdout='{"report_id": "probe1"}', stderr=""),
        subprocess.CompletedProcess([], 0, stdout="deleted", stderr=""),
    ]
    seen = []

    def fake_run(argv):
        seen.append(list(argv))
        return seq.pop(0)

    ok, detail = SatoriClient(run=fake_run).write_probe()
    assert ok and detail == "probe1"
    assert any("delete" in a for a in seen[1])


# ── discovery ────────────────────────────────────────────────────────────────

def test_recent_pushed_query_shape():
    q = recent_pushed_query(1)
    assert "language:python" in q and "pushed:>=" in q and "archived:false" in q


class _FakeClient:
    def __init__(self, items_by_tier):
        self.items_by_tier = items_by_tier
        self.calls = 0

    def search_repos(self, query):
        self.calls += 1
        # Return a fixed set regardless of tier; dedup must collapse repeats.
        for it in self.items_by_tier:
            yield it


def test_discover_dedups_across_tiers():
    items = [
        {"full_name": "a/one", "clone_url": "u1", "forks_count": 10, "stargazers_count": 3, "pushed_at": "t"},
        {"full_name": "a/one", "clone_url": "u1", "forks_count": 10, "stargazers_count": 3, "pushed_at": "t"},
        {"full_name": "b/two", "clone_url": "u2", "forks_count": 5, "stargazers_count": 1, "pushed_at": "t"},
    ]
    got = list(discover(_FakeClient(items), tiers=("stars:>=100", "stars:1..9")))
    names = [c.full_name for c in got]
    assert names == ["a/one", "b/two"]  # de-duplicated


def test_candidate_contact_gate():
    assert Candidate("a/b", "", "main", 0, 0, "", security_advisories=True).contact_skip_reason() is None
    assert Candidate("a/b", "", "main", 0, 0, "", contact_emails=["x@y"]).contact_skip_reason() is None
    assert Candidate("a/b", "", "main", 0, 0, "", security_advisories=None).contact_skip_reason() == "contactability-unknown"
    assert Candidate("a/b", "", "main", 0, 0, "", security_advisories=False).contact_skip_reason() == "no-contact-channel"


# ── evolve ───────────────────────────────────────────────────────────────────

def test_promote_staged_new_and_fold(tmp_path):
    book = Book(tmp_path)
    staged = StagedRecipe(
        schema_version=STAGE_SCHEMA_VERSION, source_fingerprint="fp",
        recipe=Recipe(id="r1", vuln_class="ssti", proven=1, offered=1, first_try=1),
        first_try=True,
    )
    r1 = promote_staged(staged, book)
    assert r1.created and r1.path.exists()
    # Promoting again folds counters rather than duplicating.
    r2 = promote_staged(staged, Book(tmp_path))
    assert not r2.created
    data = json.loads(r2.path.read_text())
    assert data["proven"] >= 2


def test_promote_rejects_unproven(tmp_path):
    staged = StagedRecipe(STAGE_SCHEMA_VERSION, "fp",
                          Recipe(id="r", vuln_class="ssti", proven=0))
    res = promote_staged(staged, Book(tmp_path))
    assert not res.created and "not proven" in res.reason


def test_release_commits_recipe_changes(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "t@t"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "t"], check=True)
    scope = "recipes"
    (tmp_path / scope).mkdir()
    (tmp_path / scope / "r.json").write_text("{}")
    ok, detail = release(tmp_path, scope, tag="v0.0.1-test")
    assert ok and "committed" in detail and "tagged" in detail
    # Nothing new → no-op.
    ok2, detail2 = release(tmp_path, scope)
    assert ok2 and "no recipe changes" in detail2


# ── full pipeline on a real target ───────────────────────────────────────────

PIPE_APP = textwrap.dedent('''
    from flask import Flask, request, render_template_string
    app = Flask(__name__)
    @app.route("/greet")
    def greet():
        name = request.args.get("name", "world")
        return render_template_string("Hi " + name)
    @app.route("/")
    def index():
        return "ok"
''')


def _route(path):
    return {"methods": ["GET"], "path": path, "framework": "flask",
            "entry_params": [], "handler_line": 1}


def test_process_checkout_proves_and_fixes(tmp_path):
    pytest.importorskip("flask")
    (tmp_path / "app.py").write_text(PIPE_APP)

    # A recipe whose exact `before` matches the app, so the deterministic fixer
    # can prove a patch end-to-end.
    book = Book(tmp_path / "corpus")
    book.save(Recipe(
        id="ssti-fix-test", vuln_class="ssti",
        before='render_template_string("Hi " + name)',
        after='render_template_string("Hi {{ n }}", n=name)',
        introduces=["context variable"],
    ))

    def fake_scan(checkout):
        return {"issues": [{
            "rule_id": "SSTI001", "cwe": "CWE-94", "file_path": "app.py",
            "line_number": 6, "code": 'render_template_string("Hi " + name)',
            "severity": "Critical", "fingerprint": "fp-ssti", "route": _route("/greet"),
        }]}

    result = process_checkout(tmp_path, "owner/repo", "rev1", fake_scan, book=book)
    assert result.any_verified
    assert result.verified[0].vuln_class == "ssti"
    # The deterministic fix was proven and a recipe staged.
    assert any(fr.proven for fr in result.fixes), [fr.reason for fr in result.fixes]
    assert result.staged_recipes
    rep = result.verified_report()
    assert rep["issues"][0]["decision"] == "publish_fixed"


# ── peer review gate ─────────────────────────────────────────────────────────

def _outcome(fp="fp1"):
    from pyspector.verify.outcome import Outcome, Reproduction
    o = Outcome.verified(fp, "ssti", Reproduction(command="curl ...", cia=["confidentiality"], evidence="e"))
    return o


def test_peer_review_accepts_real_exploit():
    from pyspector.online.peer_review import review_outcome

    def fake_claude(argv, stdin):
        verdict = {"finding_fingerprint": "fp1",
                   "exploit": {"verdict": "real", "cia": ["confidentiality"]},
                   "decision": "publish_unfixed"}
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"result": json.dumps(verdict)}), stderr="")

    v = review_outcome(_outcome(), run=fake_claude)
    assert v.publishable and v.exploit_verdict == "real"


def test_peer_review_rejects_fingerprint_mismatch():
    from pyspector.online.peer_review import review_outcome

    def fake_claude(argv, stdin):
        verdict = {"finding_fingerprint": "WRONG",
                   "exploit": {"verdict": "real", "cia": ["confidentiality"]},
                   "decision": "publish_unfixed"}
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict), stderr="")

    v = review_outcome(_outcome(), run=fake_claude)
    assert not v.publishable and "fingerprint mismatch" in v.error


def test_peer_review_publish_requires_real_with_cia():
    from pyspector.online.peer_review import review_outcome

    def fake_claude(argv, stdin):
        verdict = {"finding_fingerprint": "fp1",
                   "exploit": {"verdict": "inconclusive", "cia": []},
                   "decision": "publish_fixed"}  # contradiction: publish w/o real+cia
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(verdict), stderr="")

    v = review_outcome(_outcome(), run=fake_claude)
    assert not v.publishable


def test_peer_review_claude_failure_holds():
    from pyspector.online.peer_review import review_outcome

    def fake_claude(argv, stdin):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="auth error")

    v = review_outcome(_outcome(), run=fake_claude)
    assert v.decision == "hold_inconclusive" and not v.publishable


def test_claude_argv_is_restricted():
    from pyspector.online.peer_review import PeerReviewConfig, claude_argv
    argv = claude_argv(PeerReviewConfig())
    joined = " ".join(argv)
    assert "--no-session-persistence" in argv
    assert "--tools" in argv and "--disable-slash-commands" in argv
    assert "claude-opus" in joined


# ── contact mining ───────────────────────────────────────────────────────────

def test_mine_contact_from_security_txt(tmp_path):
    from pyspector.online.contact import mine_contact
    (tmp_path / ".well-known").mkdir()
    (tmp_path / ".well-known" / "security.txt").write_text(
        "Contact: mailto:security@acme.io\nContact: https://acme.io/report\nExpires: 2030-01-01T00:00:00Z\n"
    )
    emails, policy = mine_contact(tmp_path)
    assert "security@acme.io" in emails


def test_mine_contact_from_security_md_and_policy_url(tmp_path):
    from pyspector.online.contact import mine_contact
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "SECURITY.md").write_text(
        "# Security\nReport issues to secteam@acme.io. Do not open a public issue.\n"
    )
    emails, policy = mine_contact(tmp_path)
    assert "secteam@acme.io" in emails
    assert policy == ".github/SECURITY.md"


def test_mine_contact_from_pyproject(tmp_path):
    from pyspector.online.contact import mine_contact
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nauthors = [{name = "A", email = "maint@acme.io"}]\n'
    )
    emails, _ = mine_contact(tmp_path)
    assert "maint@acme.io" in emails


def test_mine_contact_filters_placeholders(tmp_path):
    from pyspector.online.contact import mine_contact
    (tmp_path / "SECURITY.md").write_text(
        "Email you@example.com or your-email@yourdomain.com or noreply@github.com\n"
    )
    emails, _ = mine_contact(tmp_path)
    assert emails == []  # all placeholders filtered


def test_mine_contact_empty_when_no_channel(tmp_path):
    from pyspector.online.contact import mine_contact
    (tmp_path / "README.md").write_text("just a readme, no contact")
    emails, policy = mine_contact(tmp_path)
    assert emails == [] and policy is None


# ── resumable state + dedup ──────────────────────────────────────────────────

def test_state_roundtrip_and_atomic(tmp_path):
    from pyspector.online.state import OnlineState
    s = OnlineState.load(tmp_path / "st.json")
    s.record_synced("key1", "owner/repo", "rev", 2)
    s.blacklist_repo("owner/repo")
    s.record_processed("owner/repo", "rev")
    s.save()
    s2 = OnlineState.load(tmp_path / "st.json")
    assert s2.is_synced("key1")
    assert s2.is_blacklisted("owner/repo")
    assert s2.was_processed("owner/repo", "rev")


def test_state_blacklist_is_casefolded(tmp_path):
    from pyspector.online.state import OnlineState
    s = OnlineState(tmp_path / "s.json")
    s.blacklist_repo("Owner/Repo")
    assert s.is_blacklisted("owner/repo")


def test_state_corrupt_file_resets(tmp_path):
    from pyspector.online.state import OnlineState
    (tmp_path / "bad.json").write_text("{ not valid json")
    s = OnlineState.load(tmp_path / "bad.json")
    assert s.synced == {} and s.blacklist == set()


def test_dedup_same_evidence_same_key():
    # The same proven report must map to the same sync key across runs.
    from pyspector.online.satori import sync_key
    issues = [{"fingerprint": "a", "decision": "publish_unfixed"}]
    assert sync_key("owner/repo", "rev", issues) == sync_key("owner/repo", "rev", issues)


# ── recipe promotion attestation gate ────────────────────────────────────────

def _staged(fp="fp1"):
    from pyspector.verify.recipe import Recipe, StagedRecipe, STAGE_SCHEMA_VERSION
    return StagedRecipe(STAGE_SCHEMA_VERSION, fp,
                        Recipe(id="r-"+fp, vuln_class="ssti", proven=1, offered=1))


def _verdict(fp, decision):
    from pyspector.online.peer_review import Verdict
    return Verdict(fp, "real", ["confidentiality"], decision)


def test_promote_requires_attestation_when_gated(tmp_path):
    from pyspector.online.evolve import promote_staged
    from pyspector.verify.recipe import Book
    # No attestation but gate on -> refused.
    r = promote_staged(_staged(), Book(tmp_path), attestation=None, require_attestation=True)
    assert not r.created and "no peer-review attestation" in r.reason


def test_promote_refused_on_fingerprint_mismatch(tmp_path):
    from pyspector.online.evolve import promote_staged
    from pyspector.verify.recipe import Book
    r = promote_staged(_staged("fpA"), Book(tmp_path),
                       attestation=_verdict("fpB", "publish_fixed"), require_attestation=True)
    assert not r.created and "fingerprint mismatch" in r.reason


def test_promote_refused_when_not_publish_fixed(tmp_path):
    from pyspector.online.evolve import promote_staged
    from pyspector.verify.recipe import Book
    r = promote_staged(_staged("fp1"), Book(tmp_path),
                       attestation=_verdict("fp1", "publish_unfixed"), require_attestation=True)
    assert not r.created and "did not approve a fix" in r.reason


def test_promote_succeeds_with_valid_attestation(tmp_path):
    from pyspector.online.evolve import promote_staged
    from pyspector.verify.recipe import Book
    r = promote_staged(_staged("fp1"), Book(tmp_path),
                       attestation=_verdict("fp1", "publish_fixed"), require_attestation=True)
    assert r.created


def test_promote_ungated_still_proven_only(tmp_path):
    # With the gate off, proven recipes promote as before (no attestation needed).
    from pyspector.online.evolve import promote_staged
    from pyspector.verify.recipe import Book
    r = promote_staged(_staged("fp1"), Book(tmp_path), require_attestation=False)
    assert r.created
