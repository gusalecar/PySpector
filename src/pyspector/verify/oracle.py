"""Exploitation oracles — the signals that distinguish a real exploit from a
reflected echo or a coincidence.

The highest-value, language-agnostic oracle is the **computed response**: the
request carries an *expression* (``A * B``) but never the *result*. Only a sink
that actually evaluated the expression — in Jinja, in the Python interpreter, or
in a shell — can place the product in the response. A reflected copy of the
payload therefore cannot satisfy it, and a same-input negative control proves the
product is not part of the endpoint's normal output.

Other oracles:

* **content** — a known sensitive string (``root:x:0:0`` from ``/etc/passwd``, or
  a per-run planted canary) appears in the body. Proves a file read.
* **callback** — a per-run token reaches an out-of-band marker service (SSRF), or
  carries a decoded Linux identity (``uid=…`` from a blind ``id``). Proves the
  request/command ran even with no reflected output.
"""
from __future__ import annotations

import enum
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class Canary:
    """Per-verification random material. New for every attempt so that a stale
    body from a previous run can never satisfy an oracle."""

    run_token: str
    a: int
    b: int

    @staticmethod
    def fresh() -> "Canary":
        # 4-5 digit factors: product is distinctive, unlikely to occur by chance,
        # and small enough that no interpreter overflows or scientific-notations it.
        a = secrets.randbelow(9000) + 1000
        b = secrets.randbelow(9000) + 1000
        return Canary(run_token="pyspx" + secrets.token_hex(8), a=a, b=b)

    @property
    def product(self) -> int:
        return self.a * self.b

    @property
    def product_str(self) -> str:
        return str(self.product)


class OracleKind(enum.Enum):
    # Strongest: a value only the named interpreter could derive.
    UNIQUE_PER_RUN = "unique_per_run"
    # A distinctive, stable system fact (e.g. /etc/passwd contents).
    DISTINCTIVE_SYSTEM = "distinctive_system"
    # A difference in state observed across two requests.
    STATE_DIFFERENTIAL = "state_differential"


class Oracle:
    """Abstract check over a response body (and the request that produced it)."""

    kind: OracleKind = OracleKind.UNIQUE_PER_RUN

    def satisfied_by(self, response: str, request_marker: str) -> tuple[bool, str]:
        """Return (satisfied, evidence). *request_marker* is the text actually
        placed in the request, so an oracle can reject a response that merely
        reflected the payload."""
        raise NotImplementedError

    def describe(self) -> str:
        raise NotImplementedError


class ComputedResponse(Oracle):
    """The response must contain a value the request did not — the product of an
    arithmetic expression the vulnerable interpreter evaluated."""

    kind = OracleKind.UNIQUE_PER_RUN

    def __init__(self, canary: Canary, interpreter: str):
        self.canary = canary
        self.interpreter = interpreter  # "jinja" | "python" | "shell"

    def satisfied_by(self, response: str, request_marker: str) -> tuple[bool, str]:
        product = self.canary.product_str
        if product not in response:
            return False, ""
        # Guard against the trivial case where the product literally appears in
        # what we sent (it must not — we only ever send the factors/expression).
        if product in request_marker:
            return False, "product present in request payload — inconclusive"
        return True, f"{self.interpreter} evaluated {self.canary.a}*{self.canary.b} -> {product} in response"

    def describe(self) -> str:
        return f"computed-response[{self.interpreter}] expect {self.canary.a}*{self.canary.b}={self.canary.product_str}"


class ContentInResponse(Oracle):
    """A known sensitive string appears in the body (file read)."""

    def __init__(self, needle: str, label: str, kind: OracleKind = OracleKind.DISTINCTIVE_SYSTEM):
        self.needle = needle
        self.label = label
        self.kind = kind

    def satisfied_by(self, response: str, request_marker: str) -> tuple[bool, str]:
        if self.needle in response:
            return True, f"{self.label} disclosed in response ({self.needle!r})"
        return False, ""

    def describe(self) -> str:
        return f"content-in-response[{self.label}] expect {self.needle!r}"


class TokenInResponse(Oracle):
    """A per-run planted token appears in the body (planted-canary read)."""

    kind = OracleKind.UNIQUE_PER_RUN

    def __init__(self, token: str, label: str = "planted canary"):
        self.token = token
        self.label = label

    def satisfied_by(self, response: str, request_marker: str) -> tuple[bool, str]:
        if self.token in response and self.token not in request_marker:
            return True, f"{self.label} token {self.token} returned"
        return False, ""

    def describe(self) -> str:
        return f"token-in-response expect {self.token}"


class CallbackReceived(Oracle):
    """An out-of-band oracle: the marker service saw a per-attempt token.

    Proves the target made the request / ran the command even with no reflected
    output. When *require_substring* is set (e.g. ``uid=`` for a blind ``id``), the
    callback body must also contain it, so a bare ping cannot satisfy a
    command-execution claim.
    """

    kind = OracleKind.UNIQUE_PER_RUN

    def __init__(self, marker, token: str, label: str, require_substring: str = ""):
        self.marker = marker
        self.token = token
        self.label = label
        self.require_substring = require_substring

    def satisfied_by(self, response: str, request_marker: str) -> tuple[bool, str]:
        if not self.marker.saw(self.token):
            return False, ""
        if self.require_substring:
            bodies = " ".join(self.marker.payloads(self.token))
            if self.require_substring not in bodies:
                return False, f"callback received but missing {self.require_substring!r}"
            return True, f"{self.label}: out-of-band callback {self.token} carried {self.require_substring!r}"
        return True, f"{self.label}: out-of-band callback {self.token} received"

    def describe(self) -> str:
        return f"callback[{self.label}] token {self.token}"


# Error-message signatures that only a backend database emits — strong evidence a
# quote broke out of a SQL string. Lowercased for case-insensitive matching.
SQL_ERROR_SIGNATURES = (
    "you have an error in your sql syntax",       # MySQL/MariaDB
    "unclosed quotation mark",                     # MSSQL
    "quoted string not properly terminated",       # Oracle
    "sqlite3.operationalerror",                     # SQLite (Python)
    "near \"",                                      # SQLite parser
    "syntax error at or near",                     # PostgreSQL
    "psycopg2.errors",                              # PostgreSQL (Python)
    "pg::syntaxerror",                              # PostgreSQL (Ruby, carried in some stacks)
    "org.hibernate",                                # JDBC
    "sqlexception",                                 # generic JDBC
    "warning: mysqli",                              # PHP mysqli (seen in mixed stacks)
)


class SqlErrorSignature(Oracle):
    """A database error signature appears in the response (error-based SQLi)."""

    kind = OracleKind.DISTINCTIVE_SYSTEM

    def satisfied_by(self, response: str, request_marker: str) -> tuple[bool, str]:
        low = response.lower()
        for sig in SQL_ERROR_SIGNATURES:
            if sig in low:
                return True, f"database error signature in response: {sig!r}"
        return False, ""

    def describe(self) -> str:
        return "sql-error-signature"


# Sensitive-file needles used by the path-traversal read oracle. /etc/passwd is
# world-readable and its first line is stable across Linux images.
PASSWD_NEEDLE = "root:x:0:0"
