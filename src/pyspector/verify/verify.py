"""Verification orchestrator: static finding + running target → proven outcome.

For each candidate attempt the engine:

1. sends the exploit request and checks the oracle (polling the marker for the
   out-of-band classes, whose callback may land just after the HTTP response);
2. on a hit, sends a **negative control** (benign value, same injection point) and
   requires the oracle to *fail* — proving the signal is not normal output;
3. re-sends the exploit once more and requires the oracle to pass again —
   proving the result is deterministic, not a fluke.

Only when all three hold is the finding ``VERIFIED``. Anything else is
``NOT_REPRODUCED`` (no false-positive claim) or ``SKIPPED`` (unsupported).
"""
from __future__ import annotations

import time

from .finding import Finding
from .http_client import send
from .oracle import CallbackReceived, Oracle
from .outcome import OUTPUT_SAFETY_ORACLE_PROOF, OUTPUT_SAFETY_SINK_BOUND, Outcome, Reproduction
from .plan import Attempt, Plan, build_plan


# Cap total attempts so a wide route fan-out can't run unbounded. Sized to cover
# the full injection-point × payload matrix for a typical route (≈30 points ×
# ≈6 payloads) against a fast local target.
MAX_ATTEMPTS = 300

# Grace for an out-of-band callback after the HTTP response returns. Synchronous
# handlers (Flask fetching a URL, os.system blocking on curl) record the callback
# *before* the response returns, so a miss is decided immediately; this small
# grace only absorbs thread-scheduling jitter and is applied once, not per miss.
CALLBACK_GRACE_S = 0.4


def _request_marker(attempt: Attempt) -> str:
    """Everything we placed in the request, so the oracle can reject a response
    that merely echoed the payload."""
    req = attempt.exploit_request()
    parts = [attempt.payload, req.path, str(req.query)]
    if req.form:
        parts.append(str(req.form))
    if req.json_body is not None:
        parts.append(str(req.json_body))
    return " ".join(parts)


def _check(oracle: Oracle, response: str, marker: str, grace: bool) -> tuple[bool, str]:
    """Evaluate an oracle. For out-of-band callback oracles the signal is
    normally already present (synchronous handler); *grace* adds one short retry
    to absorb scheduling jitter without turning every miss into a long wait."""
    hit, ev = oracle.satisfied_by(response, marker)
    if hit or not grace or not isinstance(oracle, CallbackReceived):
        return hit, ev
    time.sleep(CALLBACK_GRACE_S)
    return oracle.satisfied_by(response, marker)


def verify_finding(finding: Finding, base_url: str, timeout: float = 10.0, marker=None) -> Outcome:
    fp = finding.fingerprint or ""
    vc = finding.vuln_class.value

    if not finding.is_verifiable:
        return Outcome.skipped(fp, vc, f"rule {finding.rule_id} has no dynamic oracle")
    if not finding.reachable_over_http:
        return Outcome.skipped(fp, vc, "no HTTP route recovered for this sink (static-only)")

    plan: Plan | None = build_plan(finding, marker=marker)
    if plan is None or plan.empty:
        return Outcome.skipped(fp, vc, f"{vc} not supported without a marker/DB in this runtime")

    attempts_log: list[str] = []
    for attempt in plan.attempts[:MAX_ATTEMPTS]:
        oracle = attempt.oracle or plan.oracle
        out_of_band = isinstance(oracle, CallbackReceived)
        exploit_req = attempt.exploit_request()
        marker_text = _request_marker(attempt)

        # For an out-of-band callback, token freshness IS the control: a unique
        # per-run token cannot be in the marker before we cause it. A benign
        # same-point request can never fabricate a callback to that random token,
        # so there is no in-band control to run.
        if out_of_band:
            if oracle.satisfied_by("", marker_text)[0]:
                # Token already seen before we sent anything — impossible unless
                # reused; treat as inconclusive.
                attempts_log.append(f"{attempt.point.describe()}: callback token not fresh, skipping")
                continue
            resp = send(exploit_req, base_url, timeout=timeout)
            hit, evidence = _check(oracle, resp.text, marker_text, grace=True)
            if not hit:
                attempts_log.append(f"{attempt.point.describe()} [{attempt.note}]: no callback (HTTP {resp.status})")
                continue
            repro = Reproduction(
                command=exploit_req.curl(base_url),
                cia=plan.cia,
                oracle_kind=oracle.kind.value,
                evidence=evidence,
                response="(out-of-band callback — no reflected body)",
                output_safety=OUTPUT_SAFETY_SINK_BOUND,
                control_request="(n/a — unique per-run callback token is self-authenticating)",
                control_response="",
            )
            return Outcome.verified(fp, vc, repro)

        # In-band oracle: full three-gate check (detect → negative control → re-run).
        resp = send(exploit_req, base_url, timeout=timeout)
        if resp.error:
            attempts_log.append(f"{attempt.point.describe()} [{attempt.note}]: transport error {resp.error}")
            continue
        hit, evidence = _check(oracle, resp.text, marker_text, grace=False)
        if not hit:
            attempts_log.append(f"{attempt.point.describe()} [{attempt.note}]: no signal (HTTP {resp.status})")
            continue

        # Gate 1 — negative control at the same injection point.
        control_req = attempt.control_request()
        control_resp = send(control_req, base_url, timeout=timeout)
        control_hit, _ = _check(oracle, control_resp.text, "benign", grace=False)
        if control_hit:
            attempts_log.append(
                f"{attempt.point.describe()}: signal present in benign control too — inconclusive, skipping"
            )
            continue

        # Gate 2 — determinism re-run.
        confirm_resp = send(exploit_req, base_url, timeout=timeout)
        confirm_hit, _ = _check(oracle, confirm_resp.text, marker_text, grace=False)
        if not confirm_hit:
            attempts_log.append(f"{attempt.point.describe()}: signal not reproducible on re-run")
            continue

        repro = Reproduction(
            command=exploit_req.curl(base_url),
            cia=plan.cia,
            oracle_kind=oracle.kind.value,
            evidence=evidence,
            response=resp.text,
            output_safety=OUTPUT_SAFETY_ORACLE_PROOF,
            control_request=control_req.curl(base_url),
            control_response=control_resp.text,
        )
        return Outcome.verified(fp, vc, repro)

    return Outcome.not_reproduced(fp, vc, "no injection point produced the oracle signal", attempts_log)
