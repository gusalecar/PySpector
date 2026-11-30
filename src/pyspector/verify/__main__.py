"""``python -m pyspector.verify`` — run dynamic verification standalone.

Deliberately stdlib-only so it works in an environment where the compiled Rust
core (needed by the full ``pyspector`` CLI) is absent, e.g. a minimal Satori job
that only verifies a pre-computed report.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .finding import load_findings
from .runner import outcomes_to_report, verify_findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pyspector-verify", description=__doc__)
    parser.add_argument("project", help="path to the target checkout to launch and exploit")
    parser.add_argument("--report", required=True, help="pyspector scan -f json report to verify")
    parser.add_argument("--runtime", default="local", choices=["local", "docker"])
    parser.add_argument("--python-bin", default=sys.executable, help="interpreter used to launch the target")
    parser.add_argument("-o", "--output", help="write the verification report JSON here (default: stdout)")
    parser.add_argument("--all", action="store_true", help="include skipped/non-routed findings in the report")
    args = parser.parse_args(argv)

    report = json.loads(Path(args.report).read_text())
    findings = load_findings(report)
    outcomes = verify_findings(
        findings,
        Path(args.project),
        python_bin=args.python_bin,
        runtime=args.runtime,
        only_verifiable=not args.all,
    )
    out = json.dumps(outcomes_to_report(outcomes), indent=2)
    if args.output:
        Path(args.output).write_text(out)
    else:
        print(out)
    # Exit non-zero when at least one finding was proven exploitable (CI signal).
    return 1 if any(o.is_verified for o in outcomes) else 0


if __name__ == "__main__":
    raise SystemExit(main())
