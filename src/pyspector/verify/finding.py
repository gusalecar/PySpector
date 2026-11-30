"""The finding contract consumed by the verifier.

A :class:`Finding` is one issue from ``pyspector scan -f json``, classified into a
:class:`VulnClass` and carrying the routing metadata the Rust core now emits
(route path/method, candidate entry parameters, handler line). Everything the
verifier needs to build a request lives here.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Optional


class VulnClass(enum.Enum):
    """The vulnerability classes the dynamic verifier can prove.

    Only classes with a concrete, language-agnostic runtime oracle are listed.
    A finding whose rule maps to :data:`UNKNOWN` is skipped by the verifier
    (static-only), never reported as a false positive.
    """

    SSTI = "ssti"
    CODE_INJECTION = "code-injection"
    COMMAND_INJECTION = "command-injection"
    SQL_INJECTION = "sql-injection"
    PATH_TRAVERSAL = "path-traversal"
    SSRF = "ssrf"
    DESERIALIZATION = "deserialization"
    UNKNOWN = "unknown"


# Rule-id → VulnClass. Exact ids first; prefix fallbacks below handle the
# families (DESER*, AI2xx) without enumerating every member.
_EXACT_RULE_CLASS: dict[str, VulnClass] = {
    "SSTI001": VulnClass.SSTI,
    # eval / exec / dynamic import → code execution in the interpreter
    "PY507": VulnClass.CODE_INJECTION,
    "PY001": VulnClass.CODE_INJECTION,
    "IMPORT825": VulnClass.CODE_INJECTION,
    # OS command execution
    "PY102": VulnClass.COMMAND_INJECTION,
    "PY103": VulnClass.COMMAND_INJECTION,
    "PROC819": VulnClass.COMMAND_INJECTION,
    "SHELL_BYPASS001": VulnClass.COMMAND_INJECTION,
    # SQL
    "PY101": VulnClass.SQL_INJECTION,
    "ORM002": VulnClass.SQL_INJECTION,
    # Filesystem path control
    "PATH813": VulnClass.PATH_TRAVERSAL,
    "OPEN1149": VulnClass.PATH_TRAVERSAL,
    "SYMLINK816": VulnClass.PATH_TRAVERSAL,
    "ZIPSLIP001": VulnClass.PATH_TRAVERSAL,
    # Server-side request forgery
    "SSRF_001": VulnClass.SSRF,
    # Unsafe YAML load behaves like deserialization RCE
    "YAML001": VulnClass.DESERIALIZATION,
    "RUAMEL_UNSAFE001": VulnClass.DESERIALIZATION,
}

# Prefix → VulnClass for rule families.
_PREFIX_RULE_CLASS: tuple[tuple[str, VulnClass], ...] = (
    ("DESER", VulnClass.DESERIALIZATION),
    ("AI201", VulnClass.DESERIALIZATION),
    ("AI202", VulnClass.DESERIALIZATION),
    ("AI203", VulnClass.DESERIALIZATION),
    ("AI204", VulnClass.DESERIALIZATION),
    ("AI205", VulnClass.DESERIALIZATION),
    ("AI206", VulnClass.DESERIALIZATION),
    ("AI901", VulnClass.DESERIALIZATION),
    # AI agent sink variants reuse the base classes
    ("AI501", VulnClass.SSRF),
    ("AI502", VulnClass.PATH_TRAVERSAL),
    ("AI503", VulnClass.COMMAND_INJECTION),
    ("AI504", VulnClass.SQL_INJECTION),
)


def classify_rule(rule_id: str) -> VulnClass:
    """Map a PySpector rule id to the vulnerability class the verifier proves."""
    if rule_id in _EXACT_RULE_CLASS:
        return _EXACT_RULE_CLASS[rule_id]
    for prefix, cls in _PREFIX_RULE_CLASS:
        if rule_id.startswith(prefix):
            return cls
    return VulnClass.UNKNOWN


@dataclass
class Route:
    """The HTTP entry point a finding is reachable from."""

    methods: list[str] = field(default_factory=lambda: ["GET"])
    path: Optional[str] = None
    framework: Optional[str] = None
    # Handler parameters the framework binds from attacker input — candidate
    # injection points (query args, path variables).
    entry_params: list[str] = field(default_factory=list)
    handler_line: Optional[int] = None

    @property
    def path_params(self) -> list[str]:
        """Names of templated path segments: ``<name>``, ``{name}``, ``:name``.

        Flask uses ``<conv:name>`` / ``<name>``; FastAPI/Starlette use ``{name}``;
        a few routers use ``:name``. Returns them in path order.
        """
        if not self.path:
            return []
        names: list[str] = []
        import re

        for seg in re.findall(r"<([^>]+)>|\{([^}]+)\}|:([A-Za-z_]\w*)", self.path):
            raw = next(p for p in seg if p)
            # Flask converter syntax "int:name" → "name"
            name = raw.split(":")[-1].strip()
            if name:
                names.append(name)
        return names

    def concrete_path(self, substitutions: dict[str, str]) -> str:
        """Render the path template, replacing each ``path_params`` placeholder
        with the matching value from *substitutions* (unmatched params get ``1``)."""
        if not self.path:
            return "/"
        import re

        def repl(match: "re.Match[str]") -> str:
            raw = match.group(1) or match.group(2) or match.group(3)
            name = raw.split(":")[-1].strip()
            return substitutions.get(name, "1")

        return re.sub(r"<([^>]+)>|\{([^}]+)\}|:([A-Za-z_]\w*)", repl, self.path)


@dataclass
class Finding:
    """One static finding, ready for dynamic verification."""

    rule_id: str
    vuln_class: VulnClass
    file_path: str
    line_number: int
    code: str
    severity: str
    cwe: Optional[str] = None
    fingerprint: Optional[str] = None
    description: str = ""
    remediation: str = ""
    route: Optional[Route] = None

    @property
    def is_verifiable(self) -> bool:
        return self.vuln_class is not VulnClass.UNKNOWN

    @property
    def reachable_over_http(self) -> bool:
        """True when the finding carries a usable web route to drive."""
        return self.route is not None and bool(self.route.path)

    @classmethod
    def from_json(cls, obj: dict[str, Any]) -> "Finding":
        """Build a Finding from one ``issues[]`` entry of ``scan -f json``."""
        rule_id = obj["rule_id"]
        route_obj = obj.get("route")
        route = None
        if route_obj:
            route = Route(
                methods=[m.upper() for m in (route_obj.get("methods") or ["GET"])],
                path=route_obj.get("path"),
                framework=route_obj.get("framework"),
                entry_params=list(route_obj.get("entry_params") or []),
                handler_line=route_obj.get("handler_line"),
            )
        return cls(
            rule_id=rule_id,
            vuln_class=classify_rule(rule_id),
            file_path=obj["file_path"],
            line_number=int(obj.get("line_number", 0)),
            code=obj.get("code", ""),
            severity=str(obj.get("severity", "")),
            cwe=obj.get("cwe"),
            fingerprint=obj.get("fingerprint"),
            description=obj.get("description", ""),
            remediation=obj.get("remediation", ""),
            route=route,
        )


def load_findings(report: dict[str, Any]) -> list[Finding]:
    """Parse a ``pyspector scan -f json`` report into Finding objects."""
    return [Finding.from_json(it) for it in report.get("issues", [])]
