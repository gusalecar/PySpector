"""``python -m pyspector.online`` — autonomous research pass or preflight."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pyspector-online", description=__doc__)
    p.add_argument("--preflight", action="store_true", help="check tools/accounts and exit")
    p.add_argument("--corpus", default=".pyspector/fix-recipes", help="fix-recipe corpus root")
    p.add_argument("--evolve-root", help="git repo to commit promoted recipes into")
    p.add_argument("--pyspector-bin", default="pyspector")
    p.add_argument("--severity", default="HIGH", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"])
    p.add_argument("--days", type=int, default=1)
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--peer-review", action="store_true", help="require Claude peer approval before publishing")
    p.add_argument("--no-contact-gate", action="store_true", help="do not skip repos without a contact channel")
    p.add_argument("--no-sync", action="store_true", help="do not upload to Satori (shadow mode)")
    p.add_argument("--push-recipes", action="store_true", help="push promoted recipes as a release")
    args = p.parse_args(argv)

    if args.preflight:
        from .preflight import run_preflight

        pf = run_preflight(need_satori=not args.no_sync, pyspector_bin=args.pyspector_bin)
        print(pf.render())
        return 0 if pf.ready else 1

    from .controller import OnlineOptions, run_pass

    opts = OnlineOptions(
        corpus_root=Path(args.corpus),
        evolve_root=Path(args.evolve_root) if args.evolve_root else None,
        pyspector_bin=args.pyspector_bin,
        severity=args.severity,
        days=args.days,
        limit=args.limit,
        require_peer_review=args.peer_review,
        require_contact_channel=not args.no_contact_gate,
        sync_to_satori=not args.no_sync,
        push_recipes=args.push_recipes,
    )
    summary = run_pass(opts)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
