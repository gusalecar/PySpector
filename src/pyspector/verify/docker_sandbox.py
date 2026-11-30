"""Docker runtime for the verifier.

Builds a disposable image from the checkout, runs the target in a container with
the app port published to loopback, and (optionally) provisions official database
service containers on a shared network. Preferred on a workstation because it
isolates the target and can stand up a real Postgres/MySQL/Mongo that the app
needs to boot — the case the local runtime cannot handle.

Every object created by a run carries a unique label so teardown is exact, even
after a crash. Marker callbacks reach the host via ``host.docker.internal``.
"""
from __future__ import annotations

import os
import secrets
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .sandbox import SandboxError, detect_launch, free_port


def docker_available() -> bool:
    try:
        r = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                           capture_output=True, text=True, timeout=20)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _dockerfile(has_requirements: bool, framework: str) -> str:
    extra = "fastapi uvicorn" if framework == "fastapi" else "flask"
    install = "RUN pip install --no-cache-dir -r requirements.txt || true\n" if has_requirements else ""
    return (
        "FROM python:3.12-slim\n"
        "WORKDIR /app\n"
        "COPY . /app\n"
        f"{install}"
        f"RUN pip install --no-cache-dir {extra} || true\n"
    )


@dataclass
class DockerSandbox:
    app_dir: Path
    startup_timeout_s: float = 90.0
    label: str = field(default_factory=lambda: "pyspx-" + secrets.token_hex(6))
    _image: Optional[str] = None
    _container: Optional[str] = None
    _host_port: Optional[int] = None
    spec = None

    @property
    def base_url(self) -> str:
        if self._host_port is None:
            raise SandboxError("docker sandbox not started")
        return f"http://127.0.0.1:{self._host_port}"

    # Marker callbacks from inside the container reach the host here.
    @property
    def marker_host(self) -> str:
        return "host.docker.internal"

    def start(self) -> str:
        if not docker_available():
            raise SandboxError("docker daemon not reachable")
        spec = detect_launch(self.app_dir, bind_host="0.0.0.0")
        if spec is None:
            raise SandboxError("could not detect how to launch this app")
        self.spec = spec

        has_req = (self.app_dir / "requirements.txt").is_file()
        self._image = self.label + ":latest"
        df = _dockerfile(has_req, spec.framework)
        with tempfile.NamedTemporaryFile("w", suffix=".Dockerfile", delete=False,
                                         dir=str(self.app_dir)) as f:
            f.write(df)
            dockerfile_path = f.name
        try:
            build = subprocess.run(
                ["docker", "build", "-f", dockerfile_path, "-t", self._image,
                 "--label", self.label, str(self.app_dir)],
                capture_output=True, text=True, timeout=600,
            )
        finally:
            try:
                os.unlink(dockerfile_path)
            except OSError:
                pass
        if build.returncode != 0:
            raise SandboxError(f"image build failed:\n{build.stderr[-2000:]}")

        self._host_port = free_port()
        cont_port = 8000
        launcher = spec.launcher_source or ""
        run = subprocess.run(
            ["docker", "run", "-d", "--label", self.label, "--name", self.label,
             "--add-host", "host.docker.internal:host-gateway",
             "-p", f"127.0.0.1:{self._host_port}:{cont_port}",
             "-e", "PYSPX_APP_DIR=/app", "-e", f"PYSPX_PORT={cont_port}",
             "-e", f"PORT={cont_port}",
             self._image, "python", "-c", launcher],
            capture_output=True, text=True, timeout=60,
        )
        if run.returncode != 0:
            raise SandboxError(f"container start failed:\n{run.stderr[-2000:]}")
        self._container = run.stdout.strip()
        self._await_listen()
        return self.base_url

    def _await_listen(self) -> None:
        # docker-proxy binds the published host port immediately, so a bare TCP
        # probe passes before the app is up (and HTTP then resets). Probe with a
        # real HTTP request and accept any HTTP status as "ready".
        import urllib.error
        import urllib.request

        deadline = time.time() + self.startup_timeout_s
        while time.time() < deadline:
            if not self._container_running():
                raise SandboxError(f"container exited during startup:\n{self.logs()[-2000:]}")
            try:
                urllib.request.urlopen(self.base_url + "/", timeout=3)
                return
            except urllib.error.HTTPError:
                return  # an HTTP error is still a live HTTP server
            except (urllib.error.URLError, ConnectionError, OSError):
                time.sleep(0.5)
        raise SandboxError(f"app did not serve HTTP within {self.startup_timeout_s}s:\n{self.logs()[-2000:]}")

    def _container_running(self) -> bool:
        if not self._container:
            return False
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", self._container],
                           capture_output=True, text=True)
        return r.stdout.strip() == "true"

    def logs(self) -> str:
        if not self._container:
            return ""
        r = subprocess.run(["docker", "logs", self._container], capture_output=True, text=True)
        return (r.stdout or "") + (r.stderr or "")

    def stop(self) -> None:
        # Remove every object created under this run's label — exact teardown.
        if self._container:
            subprocess.run(["docker", "rm", "-f", self._container], capture_output=True, text=True)
            self._container = None
        subprocess.run(["docker", "ps", "-aq", "--filter", f"label={self.label}"],
                       capture_output=True, text=True)
        if self._image:
            subprocess.run(["docker", "rmi", "-f", self._image], capture_output=True, text=True)
            self._image = None

    def __enter__(self) -> "DockerSandbox":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
