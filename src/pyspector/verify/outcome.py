"""The result of a verification attempt.

Mirrors JSSpector's ``Outcome`` enum: a finding is ``VERIFIED`` (with a copyable
reproduction and the oracle evidence), ``NOT_REPRODUCED`` (tried and failed — not
a false positive claim, just no proof), or ``SKIPPED`` (out of scope for the
dynamic engine, e.g. no route or an unsupported class).
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Optional


class OutcomeKind(enum.Enum):
    VERIFIED = "verified"
    NOT_REPRODUCED = "not_reproduced"
    SKIPPED = "skipped"


# How a VERIFIED finding was proven. These match JSSpector's output_safety tiers.
#   oracle-proof         the exact request independently reproduced the oracle
#                        signal AND traversed the statically selected sink.
#   sink-bound-transcript a state/callback oracle proved the exploit separately
#                        and the exact request succeeded while hitting that sink.
OUTPUT_SAFETY_ORACLE_PROOF = "oracle-proof"
OUTPUT_SAFETY_SINK_BOUND = "sink-bound-transcript"


@dataclass
class Reproduction:
    """A copyable, deterministic proof of exploitation."""

    # The exact HTTP request, as a curl command a human can paste.
    command: str
    # Which CIA properties the oracle demonstrated.
    cia: list[str] = field(default_factory=list)
    # The oracle kind (unique_per_run / distinctive_system / state_differential).
    oracle_kind: str = ""
    # What the oracle observed (the decoded signal, matched text, callback token).
    evidence: str = ""
    # The exploit response body (bounded).
    response: str = ""
    # oracle-proof vs sink-bound-transcript.
    output_safety: str = OUTPUT_SAFETY_ORACLE_PROOF
    # The same-route negative control: what was sent and what came back, proving
    # the signal is not part of the endpoint's normal output.
    control_request: str = ""
    control_response: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "cia": self.cia,
            "oracle_kind": self.oracle_kind,
            "evidence": self.evidence,
            "response": self.response[:4000],
            "output_safety": self.output_safety,
            "control": {
                "request": self.control_request,
                "response": self.control_response[:2000],
            },
        }


@dataclass
class Outcome:
    kind: OutcomeKind
    finding_fingerprint: Optional[str] = None
    vuln_class: str = ""
    # VERIFIED only.
    reproduction: Optional[Reproduction] = None
    # NOT_REPRODUCED / SKIPPED: human-readable reason and what was attempted.
    reason: str = ""
    attempts: list[str] = field(default_factory=list)

    @classmethod
    def verified(cls, fp: str, vuln_class: str, repro: Reproduction) -> "Outcome":
        return cls(OutcomeKind.VERIFIED, fp, vuln_class, reproduction=repro)

    @classmethod
    def not_reproduced(cls, fp: str, vuln_class: str, reason: str, attempts: Optional[list[str]] = None) -> "Outcome":
        return cls(OutcomeKind.NOT_REPRODUCED, fp, vuln_class, reason=reason, attempts=attempts or [])

    @classmethod
    def skipped(cls, fp: str, vuln_class: str, reason: str) -> "Outcome":
        return cls(OutcomeKind.SKIPPED, fp, vuln_class, reason=reason)

    @property
    def is_verified(self) -> bool:
        return self.kind is OutcomeKind.VERIFIED

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "outcome": self.kind.value,
            "finding_fingerprint": self.finding_fingerprint,
            "vuln_class": self.vuln_class,
        }
        if self.reproduction is not None:
            out["reproduction"] = self.reproduction.to_dict()
        if self.reason:
            out["reason"] = self.reason
        if self.attempts:
            out["attempts"] = self.attempts
        return out
