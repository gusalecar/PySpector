"""Private, idempotent synchronization of proven findings to Satori.

Only a dynamically proven (and, when enabled, peer-approved) exploit is uploaded,
as a private report keyed by repository/revision/evidence. Satori owns the actual
private disclosure to the repository owner; PySpector carries the owner contact
channel (``repository_contact_emails``, ``security_policy_url``) as tags.

All Satori interaction is through the ``satori-v2`` CLI, invoked via an injected
``run`` callable so the command construction is unit-testable without the network.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Sequence


RunResult = subprocess.CompletedProcess
Runner = Callable[[Sequence[str]], RunResult]


def _default_run(argv: Sequence[str]) -> RunResult:
    return subprocess.run(list(argv), capture_output=True, text=True)


def sync_key(repository: str, revision: str, findings: list[dict]) -> str:
    """Stable idempotency key over exactly this verified evidence.

    SHA-256 over the casefolded repo, the pinned revision, and each finding's
    identity (fingerprint + decision + fix diff), sorted by fingerprint — so the
    same proof always maps to the same key and never double-reports.
    """
    items = sorted(
        (
            {
                "fingerprint": f.get("fingerprint", ""),
                "decision": f.get("decision", ""),
                "policy": f.get("policy", ""),
                "diff_sha256": f.get("diff_sha256", ""),
            }
            for f in findings
        ),
        key=lambda d: d["fingerprint"],
    )
    blob = json.dumps(
        {"repository": repository.casefold(), "revision": revision, "findings": items},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class SatoriClient:
    cli: str = "satori-v2"
    profile: Optional[str] = None
    run: Runner = _default_run

    def _base(self, json_out: bool = False) -> list[str]:
        argv = [self.cli]
        if json_out:
            argv.append("--json")
        return argv

    def whoami(self) -> tuple[bool, str]:
        res = self.run(self._base() + ["whoami"])
        return res.returncode == 0, (res.stdout or res.stderr or "").strip()

    def build_stage(self, report: dict, dest: Path) -> Path:
        """Create a throwaway Satori stage that ingests an already-proven report.

        A tiny ``pyspector`` shim cats the report, and ``.satori.yml`` runs
        ``pyspector scan --format json .`` — so Satori materializes the verified
        findings exactly as a scan would, without re-running verification.
        """
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "report.json").write_text(json.dumps(report, indent=2))
        shim = dest / "pyspector"
        shim.write_text("#!/bin/sh\nexec cat \"$(dirname \"$0\")/report.json\"\n")
        shim.chmod(shim.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        (dest / ".satori.yml").write_text(
            "tests:\n"
            "  scan:\n"
            "    assertReturnCode: 0\n"
            "    run:\n"
            "      - PATH=\".:$PATH\" pyspector scan --format json .\n"
        )
        return dest

    def upload_argv(self, stage_dir: Path, repository: str, revision: str,
                    key: str, tags: Optional[dict[str, str]] = None) -> list[str]:
        """The exact ``satori-v2 local`` command used to upload the stage."""
        argv = self._base(json_out=True) + [
            "local", str(stage_dir),
            "--visibility", "private",
            "--tag", "campaign", "verified_research",
            "--tag", "repo", repository,
            "--tag", "revision", revision,
            "--tag", "sync_key", key,
        ]
        for k, v in (tags or {}).items():
            if v:
                argv += ["--tag", k, str(v)]
        argv.append("--sync")
        return argv

    def sync(self, report: dict, repository: str, revision: str,
             tags: Optional[dict[str, str]] = None) -> tuple[bool, str, str]:
        """Upload a proven report privately. Returns (ok, sync_key, output)."""
        findings = report.get("issues", report.get("outcomes", []))
        key = sync_key(repository, revision, findings)
        work = Path(tempfile.mkdtemp(prefix="pyspx-satori-"))
        try:
            stage = self.build_stage(report, work / "stage")
            argv = self.upload_argv(stage, repository, revision, key, tags)
            res = self.run(argv)
            return res.returncode == 0, key, (res.stdout or res.stderr or "").strip()
        finally:
            import shutil

            shutil.rmtree(work, ignore_errors=True)

    def write_probe(self) -> tuple[bool, str]:
        """Prove the account can CREATE a private report (read access != write).

        Creates the smallest possible private report and deletes it again.
        """
        work = Path(tempfile.mkdtemp(prefix="pyspx-probe-"))
        try:
            (work / ".satori.yml").write_text(
                "tests:\n  probe:\n    run:\n      - echo pyspector-preflight\n"
            )
            res = self.run(self._base(json_out=True) + [
                "local", str(work), "--visibility", "private",
                "--tag", "pyspector_preflight", "probe", "--sync",
            ])
            if res.returncode != 0:
                return False, (res.stderr or res.stdout or "").strip()
            report_id = _parse_report_id(res.stdout)
            if report_id:
                self.run(self._base() + ["report", report_id, "delete"])
            return True, report_id or ""
        finally:
            import shutil

            shutil.rmtree(work, ignore_errors=True)


def _parse_report_id(stdout: str) -> str:
    try:
        obj = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return ""
    for key in ("report_id", "id", "reportId"):
        if isinstance(obj, dict) and obj.get(key):
            return str(obj[key])
    return ""
