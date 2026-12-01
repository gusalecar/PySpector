"""Unit + end-to-end tests for the dynamic-verification engine.

The oracle/plan/finding tests are pure and need no network. The end-to-end test
launches a real vulnerable Flask app through the local sandbox and proves each
class; it is skipped when Flask is not installed.
"""
import textwrap
from types import SimpleNamespace

import pytest

from pyspector.verify.finding import Finding, Route, VulnClass, classify_rule, load_findings
from pyspector.verify.oracle import Canary, ComputedResponse, ContentInResponse, PASSWD_NEEDLE
from pyspector.verify.plan import BENIGN_VALUE, build_plan
from pyspector.reporting import Reporter


# ── rule → class mapping ─────────────────────────────────────────────────────

@pytest.mark.parametrize("rule_id,expected", [
    ("SSTI001", VulnClass.SSTI),
    ("PY507", VulnClass.CODE_INJECTION),
    ("PY102", VulnClass.COMMAND_INJECTION),
    ("PY101", VulnClass.SQL_INJECTION),
    ("OPEN1149", VulnClass.PATH_TRAVERSAL),
    ("PATH813", VulnClass.PATH_TRAVERSAL),
    ("SSRF_001", VulnClass.SSRF),
    ("DESER725", VulnClass.DESERIALIZATION),
    ("AI201", VulnClass.DESERIALIZATION),
    ("G101", VulnClass.UNKNOWN),  # a secret rule has no dynamic oracle
])
def test_classify_rule(rule_id, expected):
    assert classify_rule(rule_id) is expected


# ── route templating ─────────────────────────────────────────────────────────

def test_route_path_params_flask_and_fastapi():
    assert Route(path="/user/<name>").path_params == ["name"]
    assert Route(path="/user/<int:uid>/post/<slug>").path_params == ["uid", "slug"]
    assert Route(path="/items/{item_id}").path_params == ["item_id"]


def test_route_concrete_path_substitutes_and_defaults():
    r = Route(path="/user/<int:uid>/post/<slug>")
    assert r.concrete_path({"uid": "7", "slug": "x"}) == "/user/7/post/x"
    # Unmatched placeholders fall back to a harmless default.
    assert r.concrete_path({"uid": "7"}) == "/user/7/post/1"


# ── oracles ──────────────────────────────────────────────────────────────────

def test_computed_response_requires_product_not_in_request():
    c = Canary(run_token="t", a=3, b=4)  # product 12
    oracle = ComputedResponse(c, "jinja")
    # product present in response, absent from request → satisfied
    ok, ev = oracle.satisfied_by("answer is 12 here", "{{3*4}}")
    assert ok and "12" in ev
    # a reflected payload that already contains the product → rejected
    ok2, _ = oracle.satisfied_by("12", "literally 12 in the request")
    assert not ok2
    # product absent → not satisfied
    assert oracle.satisfied_by("nothing", "{{3*4}}")[0] is False


def test_content_oracle_detects_passwd():
    oracle = ContentInResponse(PASSWD_NEEDLE, "/etc/passwd")
    assert oracle.satisfied_by("root:x:0:0:root:/root:/bin/bash", "..%2fetc%2fpasswd")[0]
    assert oracle.satisfied_by("no secrets here", "x")[0] is False


# ── plan construction ────────────────────────────────────────────────────────

def _finding(rule_id, path, methods=("GET",), entry_params=()):
    return Finding(
        rule_id=rule_id, vuln_class=classify_rule(rule_id), file_path="app.py",
        line_number=1, code="", severity="High",
        route=Route(methods=list(methods), path=path, entry_params=list(entry_params)),
    )


def test_build_plan_ssti_has_jinja_payloads_and_cia():
    plan = build_plan(_finding("SSTI001", "/greet"))
    assert plan is not None
    # Payloads carry the factor EXPRESSION, never the product (the whole point of
    # the computed-response oracle). The product must appear only after the
    # target evaluates it.
    expr = f"{plan.canary.a}*{plan.canary.b}"
    assert any(expr in a.payload for a in plan.attempts)
    assert all(plan.canary.product_str not in a.payload for a in plan.attempts)
    assert "confidentiality" in plan.cia and "availability" in plan.cia


def test_build_plan_path_traversal_targets_passwd():
    plan = build_plan(_finding("OPEN1149", "/read"))
    assert plan is not None
    assert any("etc/passwd" in a.payload for a in plan.attempts)
    assert plan.cia == ["confidentiality"]


def test_build_plan_prefers_path_parameter_injection():
    plan = build_plan(_finding("SSTI001", "/user/<name>", entry_params=["name"]))
    assert plan is not None
    # The first injection point must be the templated path segment.
    assert plan.attempts[0].point.kind == "path"
    assert plan.attempts[0].point.name == "name"


def test_build_plan_none_without_route():
    f = Finding(rule_id="SSTI001", vuln_class=VulnClass.SSTI, file_path="a.py",
                line_number=1, code="", severity="High", route=None)
    assert build_plan(f) is None


def test_sqli_has_error_based_plan():
    # SQLi is provable error-based without a DB service.
    plan = build_plan(_finding("PY101", "/user"))
    assert plan is not None
    assert any(a.payload == "'" for a in plan.attempts)


def test_ssrf_and_deser_need_a_marker():
    # Out-of-band classes cannot be planned without a marker service.
    assert build_plan(_finding("SSRF_001", "/fetch")) is None
    assert build_plan(_finding("DESER725", "/load", methods=["POST"])) is None


def test_unknown_class_has_no_plan():
    assert build_plan(_finding("G101", "/x")) is None


# ── reporting emits the routing block + fingerprint ──────────────────────────

def test_reporter_json_includes_route_and_fingerprint():
    issue = SimpleNamespace(
        rule_id="SSTI001", description="d", file_path="app.py", line_number=20,
        code="render_template_string(...)", severity="Severity.Critical",
        confidence="High", remediation="r", cwe="CWE-94",
        route_methods=["GET", "POST"], route_path="/greet", route_framework="flask",
        entry_params=["name"], handler_line=18,
        get_fingerprint=lambda: "abc123",
    )
    import json
    data = json.loads(Reporter([issue], "json").to_json())
    it = data["issues"][0]
    assert it["fingerprint"] == "abc123"
    assert it["route"]["path"] == "/greet"
    assert it["route"]["methods"] == ["GET", "POST"]
    assert it["route"]["entry_params"] == ["name"]
    # A finding with no route must NOT carry a route block.
    plain = SimpleNamespace(
        rule_id="G101", description="d", file_path="s.py", line_number=1, code="x",
        severity="Severity.Low", confidence="Low", remediation="", cwe=None,
        route_methods=[], route_path=None, route_framework=None,
        entry_params=[], handler_line=None, get_fingerprint=lambda: "z",
    )
    pdata = json.loads(Reporter([plain], "json").to_json())
    assert "route" not in pdata["issues"][0]


# ── end-to-end against a real Flask target ───────────────────────────────────

VULN_APP = textwrap.dedent('''
    import os, sqlite3, pickle, urllib.request
    from flask import Flask, request, render_template_string
    app = Flask(__name__)

    _db = sqlite3.connect(":memory:", check_same_thread=False)
    _db.execute("CREATE TABLE users (id TEXT, name TEXT)")
    _db.execute("INSERT INTO users VALUES ('1', 'alice')")
    _db.commit()

    @app.route("/greet")
    def greet():
        return render_template_string("Hello " + request.args.get("name", "world"))

    @app.route("/calc")
    def calc():
        return "r=" + str(eval(request.args.get("expr", "0")))

    @app.route("/ping")
    def ping():
        return os.popen("echo hi " + request.args.get("host", "h")).read()

    @app.route("/read")
    def read():
        with open(request.args.get("file", "/dev/null")) as fh:
            return fh.read()

    @app.route("/user")
    def user():
        # Error-based SQLi: the query error text is returned to the client.
        q = "SELECT * FROM users WHERE id = '" + request.args.get("id", "1") + "'"
        try:
            return str(_db.execute(q).fetchall())
        except Exception as e:
            return "error: " + str(e)

    @app.route("/fetch")
    def fetch():
        # SSRF: the server fetches an attacker-controlled URL.
        return urllib.request.urlopen(request.args.get("url", "http://127.0.0.1"), timeout=4).read()

    @app.route("/load", methods=["POST"])
    def load():
        # Insecure deserialization of the raw request body.
        obj = pickle.loads(request.get_data())
        return "loaded " + str(obj)

    @app.route("/safe")
    def safe():
        return "you said " + request.args.get("q", "")
''')


@pytest.fixture()
def vuln_app(tmp_path):
    (tmp_path / "app.py").write_text(VULN_APP)
    return tmp_path


def _verify_one(rule_id, path, project):
    from pyspector.verify.runner import verify_findings
    f = _finding(rule_id, path)
    f.fingerprint = rule_id
    return verify_findings([f], project)[0]


@pytest.mark.parametrize("rule_id,path,methods", [
    ("SSTI001", "/greet", ("GET",)),
    ("PY507", "/calc", ("GET",)),
    ("PY102", "/ping", ("GET",)),
    ("OPEN1149", "/read", ("GET",)),
    ("PY101", "/user", ("GET",)),        # error-based SQLi (embedded SQLite)
    ("SSRF_001", "/fetch", ("GET",)),    # out-of-band SSRF via marker
    ("DESER725", "/load", ("POST",)),    # pickle gadget via marker callback
])
def test_e2e_verifies_each_class(rule_id, path, methods, vuln_app):
    pytest.importorskip("flask")
    from pyspector.verify.runner import verify_findings
    f = _finding(rule_id, path, methods=methods)
    f.fingerprint = rule_id
    outcome = verify_findings([f], vuln_app)[0]
    assert outcome.is_verified, f"{rule_id} on {path} not verified: {outcome.reason}"
    assert outcome.reproduction.cia
    assert outcome.reproduction.evidence


def test_e2e_rejects_false_positive_lookalike(vuln_app):
    pytest.importorskip("flask")
    # Claim SSTI on the /safe echo endpoint — must NOT verify.
    outcome = _verify_one("SSTI001", "/safe", vuln_app)
    assert not outcome.is_verified


@pytest.mark.slow
def test_e2e_docker_runtime_proves_ssti(vuln_app):
    """The Docker runtime builds an image, runs the target in a container, and
    proves SSTI through it. Skipped when Docker is unavailable."""
    pytest.importorskip("flask")
    from pyspector.verify.docker_sandbox import docker_available
    if not docker_available():
        pytest.skip("docker daemon not reachable")
    from pyspector.verify.runner import verify_findings
    f = _finding("SSTI001", "/greet")
    f.fingerprint = "ssti-docker"
    outcome = verify_findings([f], vuln_app, runtime="docker")[0]
    assert outcome.is_verified, outcome.reason


def test_e2e_benign_control_value_is_inert():
    # The control value must contain no template/shell/path metacharacters.
    for ch in "{}$`;|/<>":
        assert ch not in BENIGN_VALUE


# ── fix recipes + fix harness ────────────────────────────────────────────────

def test_recipe_apply_exact_match_only():
    from pyspector.verify.recipe import Recipe
    r = Recipe(id="x", vuln_class="ssti", before="eval(data)", after="literal_eval(data)")
    assert r.apply_to("y = eval(data)") == "y = literal_eval(data)"
    # No exact match → no change (replay is always a safe exact substitution).
    assert r.apply_to("y = eval( data )") is None


def test_book_lookup_prefers_same_sink_and_rate(tmp_path):
    from pyspector.verify.recipe import Book, Recipe
    (tmp_path / "recipes" / "sql-injection").mkdir(parents=True)
    hi = Recipe(id="hi", vuln_class="sql-injection", sink="execute", proven=5, offered=5)
    lo = Recipe(id="lo", vuln_class="sql-injection", sink="", proven=0, offered=9)
    book = Book(tmp_path)
    book.save(hi)
    book.save(lo)
    ranked = book.lookup("sql-injection", sink="execute")
    assert ranked[0].id == "hi"  # same sink + high rate first


SSTI_FIX = textwrap.dedent('''
    import os
    from flask import Flask, request, render_template_string
    app = Flask(__name__)

    @app.route("/greet")
    def greet():
        # Fixed: user value is a context variable, not template source.
        return render_template_string("Hello {{ name }}", name=request.args.get("name", "world"))

    @app.route("/")
    def index():
        return "ok"
''')


@pytest.fixture()
def ssti_only_app(tmp_path):
    (tmp_path / "app.py").write_text(textwrap.dedent('''
        from flask import Flask, request, render_template_string
        app = Flask(__name__)
        @app.route("/greet")
        def greet():
            return render_template_string("Hello " + request.args.get("name", "world"))
        @app.route("/")
        def index():
            return "ok"
    '''))
    return tmp_path


def test_fix_harness_accepts_a_real_fix(ssti_only_app):
    pytest.importorskip("flask")
    from pyspector.verify.fix import FixCandidate, FixHarness
    f = _finding("SSTI001", "/greet")
    f.fingerprint = "ssti"
    res = FixHarness(ssti_only_app).validate(
        f, FixCandidate(file_path="app.py", new_content=SSTI_FIX, recipe_id="seed-ssti-context-variable"),
    )
    assert res.proven, res.reason
    assert res.staged is not None and res.staged.recipe.proven == 1


def test_fix_harness_never_mutates_the_original_checkout(ssti_only_app):
    """Regression: an absolute finding path must patch the isolated COPY, never
    the original source under analysis."""
    pytest.importorskip("flask")
    from pyspector.verify.fix import FixCandidate, FixHarness
    original = (ssti_only_app / "app.py").read_text()
    f = _finding("SSTI001", "/greet")
    f.fingerprint = "ssti"
    # Absolute path, as the scanner emits.
    abs_path = str((ssti_only_app / "app.py").resolve())
    FixHarness(ssti_only_app).validate(
        f, FixCandidate(file_path=abs_path, new_content=SSTI_FIX, recipe_id="r"),
    )
    assert (ssti_only_app / "app.py").read_text() == original, "harness mutated the original checkout"


def test_fix_harness_rejects_noop_fix(ssti_only_app):
    pytest.importorskip("flask")
    from pyspector.verify.fix import FixCandidate, FixHarness
    f = _finding("SSTI001", "/greet")
    f.fingerprint = "ssti"
    still_vuln = (ssti_only_app / "app.py").read_text() + "\n# cosmetic change only\n"
    res = FixHarness(ssti_only_app).validate(
        f, FixCandidate(file_path="app.py", new_content=still_vuln, recipe_id="noop"),
    )
    assert not res.proven
    assert "still reproduces" in res.reason
