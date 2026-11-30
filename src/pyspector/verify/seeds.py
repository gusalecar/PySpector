"""Built-in Python fix recipes — one or two sound patterns per class.

These guide the fixer (an AI proposer, or deterministic replay when a recipe's
`before` matches exactly). Each carries the API tokens a correct fix introduces
and a one-sentence rationale, mirroring JSSpector's seed corpus.
"""
from __future__ import annotations

from functools import lru_cache

from .recipe import Recipe


@lru_cache(maxsize=1)
def seed_recipes() -> tuple[Recipe, ...]:
    return (
        Recipe(
            id="seed-ssti-context-variable",
            vuln_class="ssti",
            introduces=["render_template", "| e", "autoescape"],
            note="Never build the template source from request data. Render a fixed "
                 "template and pass the user value as a context variable, so it is "
                 "data rendered through autoescaping, not template code.",
            before='render_template_string("Hello " + name)',
            after='render_template_string("Hello {{ name }}", name=name)',
        ),
        Recipe(
            id="seed-code-injection-literal-eval",
            vuln_class="code-injection",
            introduces=["ast.literal_eval"],
            note="Replace eval()/exec() of request data with ast.literal_eval for "
                 "data, or an explicit allowlisted dispatch for behavior. Never "
                 "evaluate attacker text as code.",
            before="eval(",
            after="ast.literal_eval(",
        ),
        Recipe(
            id="seed-command-subprocess-list",
            vuln_class="command-injection",
            sink="os.system",
            introduces=["subprocess.run", "shell=False"],
            note="Replace a shell string built from request data with "
                 "subprocess.run([...], shell=False), passing every token as a "
                 "separate list argument and validating any selected executable.",
            before="os.system(",
            after="subprocess.run(",
        ),
        Recipe(
            id="seed-path-basename",
            vuln_class="path-traversal",
            introduces=["os.path.basename"],
            note="Reduce the request-controlled segment to its base name before "
                 "joining it to the base directory, so ../ cannot leave the root; "
                 "or resolve the final path and confirm it stays within the root.",
            before="open(fname)",
            after="open(os.path.join(BASE_DIR, os.path.basename(fname)))",
        ),
        Recipe(
            id="seed-sql-parameterized",
            vuln_class="sql-injection",
            sink="execute",
            introduces=["?", "%s", "parameters"],
            note="Use a parameterized query: pass a placeholder (? or %s) and the "
                 "value as a bound parameter, never string concatenation.",
            before='"SELECT * FROM users WHERE id = \'" + uid + "\'"',
            after='"SELECT * FROM users WHERE id = ?", (uid,)',
        ),
        Recipe(
            id="seed-ssrf-allowlist",
            vuln_class="ssrf",
            introduces=["urlparse", "allowlist", "hostname"],
            note="Validate the request URL's scheme and hostname against an explicit "
                 "allowlist of permitted hosts before fetching, and reject "
                 "redirects to disallowed hosts.",
            before="urlopen(url)",
            after="urlopen(require_allowed(url))",
        ),
        Recipe(
            id="seed-deser-json",
            vuln_class="deserialization",
            introduces=["json.loads", "yaml.safe_load"],
            note="Replace pickle/yaml.unsafe_load of request bytes with a safe "
                 "format: json.loads for data, or yaml.safe_load for YAML. Never "
                 "deserialize attacker-controlled pickles.",
            before="pickle.loads(",
            after="json.loads(",
        ),
    )
