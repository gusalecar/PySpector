"""Environment preflight: prove every tool and account a pass needs before it
starts, so it never runs for a long time only to fail on a missing credential.

``pyspector online --preflight`` prints the same report and exits 0 (ready) or
1 (not ready).
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

from .github import discover_tokens
from .satori import SatoriClient


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    required: bool = True


@dataclass
class Preflight:
    checks: list[Check] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return all(c.ok for c in self.checks if c.required)

    def render(self) -> str:
        lines = []
        for c in self.checks:
            mark = "OK " if c.ok else ("XX " if c.required else "-- ")
            lines.append(f"[{mark}] {c.name}: {c.detail}")
        lines.append("")
        lines.append("READY" if self.ready else "NOT READY")
        return "\n".join(lines)


def _tool_ok(name: str, *version_args: str) -> Check:
    path = shutil.which(name)
    if not path:
        return Check(f"tool:{name}", False, "not found on PATH")
    try:
        res = subprocess.run([path, *(version_args or ("--version",))],
                             capture_output=True, text=True, timeout=15)
        first = (res.stdout or res.stderr or "").splitlines()
        return Check(f"tool:{name}", res.returncode == 0, first[0] if first else path)
    except (OSError, subprocess.SubprocessError) as e:
        return Check(f"tool:{name}", False, str(e))


def run_preflight(need_satori: bool = True, need_docker: bool = False,
                  pyspector_bin: str = "pyspector",
                  satori: Optional[SatoriClient] = None) -> Preflight:
    pf = Preflight()
    pf.checks.append(_tool_ok("git"))
    # The scanner CLI is a click group without a top-level --version, so probe it
    # with --help (exit 0) to confirm it is installed and runnable.
    pf.checks.append(_tool_ok(pyspector_bin, "--help"))
    # gh and docker are optional helpers.
    gh = _tool_ok("gh", "--version"); gh.required = False
    pf.checks.append(gh)
    if need_docker:
        pf.checks.append(_docker_check())
    else:
        d = _docker_check(); d.required = False
        pf.checks.append(d)

    tokens = discover_tokens()
    pf.checks.append(Check("github:tokens", bool(tokens),
                           f"{len(tokens)} token(s) available" if tokens else "no GITHUB_TOKENS / gh auth",
                           required=False))

    if need_satori:
        client = satori or SatoriClient()
        ok, who = client.whoami()
        pf.checks.append(Check("satori:whoami", ok, who or "satori-v2 whoami failed"))
        if ok:
            wok, wdetail = client.write_probe()
            pf.checks.append(Check("satori:write-probe", wok,
                                   "can create private reports" if wok else wdetail))
    return pf


def _docker_check() -> Check:
    path = shutil.which("docker")
    if not path:
        return Check("docker", False, "docker not found")
    try:
        res = subprocess.run([path, "info", "--format", "{{.ServerVersion}}"],
                             capture_output=True, text=True, timeout=20)
        return Check("docker", res.returncode == 0,
                     f"server {res.stdout.strip()}" if res.returncode == 0 else "daemon unreachable")
    except (OSError, subprocess.SubprocessError) as e:
        return Check("docker", False, str(e))
