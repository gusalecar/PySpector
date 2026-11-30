"""Target-application runtime.

Two runtimes mirror JSSpector:

* :class:`LocalSandbox` runs the target directly, for an already-disposable
  environment such as a Satori CI job. **No Docker required.**
* :class:`DockerSandbox` (see :mod:`.docker_sandbox`) isolates the target and
  provisions database services; preferred on a workstation.

Both expose the same interface: :meth:`start` → a base URL, :meth:`stop`.

The hard part is **launch detection** — figuring out how to start an arbitrary
Python web app. :func:`detect_launch` recognizes Flask, FastAPI/Starlette and
Django and produces a deterministic command that binds to a port we choose.
"""
from __future__ import annotations

import os
import re
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class LaunchSpec:
    """How to start a target app and where to reach it."""

    framework: str  # "flask" | "fastapi" | "django" | "wsgi"
    app_dir: Path
    # A generated launcher script body, or None to use `argv` directly.
    launcher_source: Optional[str] = None
    argv: Optional[list[str]] = None
    note: str = ""


_FLASK_APP_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*Flask\s*\(", re.M)
_FASTAPI_APP_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(?:FastAPI|Starlette)\s*\(", re.M)


def _module_name(app_dir: Path, file: Path) -> str:
    """Dotted import path of *file* relative to *app_dir*."""
    rel = file.relative_to(app_dir).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def detect_launch(app_dir: Path, bind_host: str = "127.0.0.1") -> Optional[LaunchSpec]:
    """Inspect a checkout and return how to launch its web app, or None.

    Detection order matches real-world prevalence: Django (manage.py) → an
    explicit Flask/FastAPI app object → nothing. *bind_host* is the interface the
    app binds to: loopback for the local runtime, ``0.0.0.0`` inside a container
    so the published port is reachable.
    """
    app_dir = app_dir.resolve()

    # Django: a manage.py that calls execute_from_command_line.
    manage = app_dir / "manage.py"
    if manage.is_file() and "execute_from_command_line" in _read(manage):
        return LaunchSpec(
            framework="django",
            app_dir=app_dir,
            argv=["manage.py", "runserver", "--noreload", f"{bind_host}:{{port}}"],
            note="django manage.py runserver",
        )

    # Flask / FastAPI: scan non-vendored .py files for an app assignment.
    candidates = _python_files(app_dir)
    # Prefer a conventional entry filename if present.
    def rank(p: Path) -> tuple:
        name = p.name
        pref = {"app.py": 0, "main.py": 1, "wsgi.py": 2, "asgi.py": 2, "server.py": 3}.get(name, 5)
        return (pref, len(p.relative_to(app_dir).parts), str(p))

    for file in sorted(candidates, key=rank):
        text = _read(file)
        m = _FLASK_APP_RE.search(text)
        if m:
            mod = _module_name(app_dir, file)
            var = m.group(1)
            return LaunchSpec(
                framework="flask",
                app_dir=app_dir,
                launcher_source=_flask_launcher(mod, var, bind_host),
                note=f"flask app {mod}:{var}",
            )
        m = _FASTAPI_APP_RE.search(text)
        if m:
            mod = _module_name(app_dir, file)
            var = m.group(1)
            return LaunchSpec(
                framework="fastapi",
                app_dir=app_dir,
                launcher_source=_fastapi_launcher(mod, var, bind_host),
                note=f"asgi app {mod}:{var}",
            )
    return None


def _flask_launcher(module: str, var: str, host: str = "127.0.0.1") -> str:
    return (
        "import os, sys\n"
        "sys.path.insert(0, os.environ['PYSPX_APP_DIR'])\n"
        f"from {module} import {var} as _app\n"
        f"_app.run(host='{host}', port=int(os.environ['PYSPX_PORT']), "
        "debug=False, use_reloader=False, threaded=True)\n"
    )


def _fastapi_launcher(module: str, var: str, host: str = "127.0.0.1") -> str:
    return (
        "import os, sys\n"
        "sys.path.insert(0, os.environ['PYSPX_APP_DIR'])\n"
        "import uvicorn\n"
        f"uvicorn.run('{module}:{var}', host='{host}', "
        "port=int(os.environ['PYSPX_PORT']), log_level='warning')\n"
    )


def _python_files(root: Path, limit: int = 400) -> list[Path]:
    skip = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "tests", "test", "migrations", "site-packages"}
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip and not d.startswith(".")]
        for fn in filenames:
            if fn.endswith(".py"):
                out.append(Path(dirpath) / fn)
                if len(out) >= limit:
                    return out
    return out


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


class SandboxError(RuntimeError):
    pass


@dataclass
class LocalSandbox:
    """Run a target app as a child process in the current (disposable) environment.

    Only safe where the environment is itself throwaway (a Satori job, a CI
    container). The verifier refuses the local runtime otherwise unless
    ``force`` is set.
    """

    app_dir: Path
    python_bin: str = sys.executable
    startup_timeout_s: float = 25.0
    env: dict[str, str] = field(default_factory=dict)
    _proc: Optional[subprocess.Popen] = None
    _port: Optional[int] = None
    _launcher_path: Optional[Path] = None
    _log_path: Optional[Path] = None
    spec: Optional[LaunchSpec] = None

    @property
    def base_url(self) -> str:
        if self._port is None:
            raise SandboxError("sandbox not started")
        return f"http://127.0.0.1:{self._port}"

    def start(self) -> str:
        spec = detect_launch(self.app_dir)
        if spec is None:
            raise SandboxError("could not detect how to launch this app (no Flask/FastAPI/Django entry point found)")
        self.spec = spec
        port = free_port()
        self._port = port
        env = os.environ.copy()
        env.update(self.env)
        env["PYSPX_APP_DIR"] = str(spec.app_dir)
        env["PYSPX_PORT"] = str(port)
        env["PORT"] = str(port)  # many apps honor $PORT
        env.setdefault("PYTHONUNBUFFERED", "1")

        import tempfile

        workdir = Path(tempfile.mkdtemp(prefix="pyspx-verify-"))
        self._log_path = workdir / "app.log"
        log = open(self._log_path, "wb")

        if spec.launcher_source is not None:
            self._launcher_path = workdir / "_pyspx_launch.py"
            self._launcher_path.write_text(spec.launcher_source)
            argv = [self.python_bin, str(self._launcher_path)]
        else:
            argv = [self.python_bin] + [
                a.format(host="127.0.0.1", port=port) for a in (spec.argv or [])
            ]

        self._proc = subprocess.Popen(
            argv,
            cwd=str(spec.app_dir),
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,  # own process group for clean teardown
        )
        self._await_listen()
        return self.base_url

    def _await_listen(self) -> None:
        deadline = time.time() + self.startup_timeout_s
        assert self._port is not None
        while time.time() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                raise SandboxError(f"app exited during startup (code {self._proc.returncode}):\n{self.logs()[-2000:]}")
            if _port_open(self._port):
                return
            time.sleep(0.2)
        raise SandboxError(f"app did not start listening on port {self._port} within {self.startup_timeout_s}s:\n{self.logs()[-2000:]}")

    def logs(self) -> str:
        if self._log_path and self._log_path.exists():
            return self._log_path.read_text(encoding="utf-8", errors="replace")
        return ""

    def stop(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                try:
                    self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        self._proc = None

    def __enter__(self) -> "LocalSandbox":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
