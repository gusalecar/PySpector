"""Drive verification over a whole scan report against one checkout.

Starts a single sandbox for the target, verifies every verifiable finding against
it, and returns the outcomes. This is what ``pyspector verify`` and the online
controller call.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

from .finding import Finding, VulnClass, load_findings
from .marker import MarkerService
from .outcome import Outcome
from .sandbox import LocalSandbox, SandboxError
from .verify import verify_finding

# Classes whose proof needs the out-of-band marker service.
_MARKER_CLASSES = {VulnClass.SSRF, VulnClass.DESERIALIZATION}


def verify_report(
    report_path: Path,
    project_dir: Path,
    python_bin: str = sys.executable,
    runtime: str = "local",
    only_verifiable: bool = True,
) -> list[Outcome]:
    """Verify every finding in *report_path* against the app in *project_dir*."""
    report = json.loads(Path(report_path).read_text())
    findings = load_findings(report)
    return verify_findings(findings, project_dir, python_bin=python_bin, runtime=runtime, only_verifiable=only_verifiable)


def verify_findings(
    findings: list[Finding],
    project_dir: Path,
    python_bin: str = sys.executable,
    runtime: str = "local",
    only_verifiable: bool = True,
) -> list[Outcome]:
    verifiable = [f for f in findings if f.reachable_over_http and f.is_verifiable]
    outcomes: list[Outcome] = []

    # Record skips for the rest so the report is complete.
    if not only_verifiable:
        for f in findings:
            if f not in verifiable:
                reason = "no route" if not f.reachable_over_http else "unsupported class"
                outcomes.append(Outcome.skipped(f.fingerprint or "", f.vuln_class.value, reason))

    if not verifiable:
        return outcomes

    if runtime == "docker":
        from .docker_sandbox import DockerSandbox

        sandbox = DockerSandbox(app_dir=Path(project_dir))
        marker_host = sandbox.marker_host
    elif runtime == "local":
        sandbox = LocalSandbox(app_dir=Path(project_dir), python_bin=python_bin)
        marker_host = None  # loopback; target shares the host
    else:
        raise ValueError(f"unknown runtime {runtime!r}")

    try:
        base_url = sandbox.start()
    except SandboxError as e:
        # Could not launch the app: every finding is inconclusive, not a false positive.
        for f in verifiable:
            outcomes.append(Outcome.not_reproduced(f.fingerprint or "", f.vuln_class.value, f"sandbox failed: {e}"))
        return outcomes

    # Recover the real request parameter names from each handler's source so the
    # verifier injects at the actual parameter, not only guessed common names.
    _augment_entry_params(verifiable, Path(project_dir))

    marker: Optional[MarkerService] = None
    if any(f.vuln_class in _MARKER_CLASSES for f in verifiable):
        marker = MarkerService().start()
        if marker_host:
            marker.reachable_host = marker_host
    try:
        for f in verifiable:
            outcomes.append(verify_finding(f, base_url, marker=marker))
    finally:
        sandbox.stop()
        if marker is not None:
            marker.stop()
    return outcomes


def _augment_entry_params(findings: list[Finding], project_dir: Path) -> None:
    """Read each handler's source and add the request parameter names it uses to
    the finding's route, so the verifier injects at the real parameter first."""
    from .plan import extract_request_params

    cache: dict[str, str] = {}
    for f in findings:
        if f.route is None:
            continue
        path = str(project_dir / f.file_path)
        if path not in cache:
            try:
                cache[path] = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                cache[path] = ""
        names = extract_request_params(cache[path], f.route.handler_line)
        for n in names:
            if n not in f.route.entry_params:
                f.route.entry_params.append(n)


def outcomes_to_report(outcomes: list[Outcome]) -> dict:
    verified = [o for o in outcomes if o.is_verified]
    return {
        "summary": {
            "total": len(outcomes),
            "verified": len(verified),
            "not_reproduced": sum(1 for o in outcomes if o.kind.value == "not_reproduced"),
            "skipped": sum(1 for o in outcomes if o.kind.value == "skipped"),
        },
        "outcomes": [o.to_dict() for o in outcomes],
    }
