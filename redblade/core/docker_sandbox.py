"""Docker sandbox for safe DAST testing.

Builds and runs the target application in an isolated Docker container
so that pentest payloads can be tested safely without affecting live systems.

Pattern:
1. Detect Dockerfile or docker-compose.yml in source
2. Build the image (or docker compose up --build)
3. Run the container, poll until it responds
4. Pentest executes against http://localhost:{port}
5. Tear down after testing

This module is OPTIONAL — if Docker is not available, has no Dockerfile/
docker-compose.yml, or fails to start, pentest falls back to running
against the live target URL (with guardrail authorization) instead of
blocking the phase.
"""

import shutil
import subprocess
import time
from pathlib import Path

import httpx
from rich.console import Console

console = Console()

CONTAINER_NAME = "redblade-sandbox"
IMAGE_TAG = "redblade-sandbox:latest"
DEFAULT_PORT = 8080


class DockerSandbox:
    """Manages Docker container lifecycle for DAST testing, via the `docker` CLI."""

    def __init__(self, source_dir: Path, config: dict | None = None):
        self.source_dir = Path(source_dir)
        self.config = config or {}
        self.container_url: str = ""
        self.uses_compose = False
        self.compose_file = self.source_dir / "docker-compose.yml"
        self.port = self.config.get("sandbox_port", DEFAULT_PORT)

        self.available = shutil.which("docker") is not None
        if self.available:
            console.print("[green]  ✓ Docker CLI available[/green]")
        else:
            console.print(
                "[yellow]  ⚠ Docker not installed. Pentest will run against the live target URL.[/yellow]"
            )

    def _run(self, cmd: list[str], timeout: int = 300, cwd: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd, cwd=str(cwd or self.source_dir), capture_output=True, text=True, timeout=timeout,
        )

    def build_and_run(self) -> str | None:
        """Build and start the target in a Docker container. Returns the
        localhost URL to test against, or None if the sandbox can't be used
        (missing Docker, no Dockerfile/compose file, build/run/health failure)."""
        if not self.available:
            return None

        dockerfile = self.source_dir / "Dockerfile"
        if not dockerfile.exists() and not self.compose_file.exists():
            console.print("[dim]  No Dockerfile or docker-compose.yml found. Skipping sandbox.[/dim]")
            return None

        console.print("[cyan]  Building Docker sandbox...[/cyan]")

        try:
            if self.compose_file.exists():
                self.uses_compose = True
                result = self._run(["docker", "compose", "-f", str(self.compose_file), "up", "-d", "--build"])
                if result.returncode != 0:
                    console.print(f"[yellow]  ⚠ docker compose up failed: {result.stderr.strip()[:300]}[/yellow]")
                    return None
            else:
                build = self._run(["docker", "build", "-t", IMAGE_TAG, "."])
                if build.returncode != 0:
                    console.print(f"[yellow]  ⚠ docker build failed: {build.stderr.strip()[:300]}[/yellow]")
                    return None

                # Clear a stale container from a previous run before starting a fresh one.
                subprocess.run(["docker", "rm", "-f", CONTAINER_NAME], capture_output=True, timeout=30)

                # Default to bridge networking (not --network=none): the sandbox
                # must still be reachable from the host via the published port.
                # Full network isolation (no egress) should use a dedicated
                # `docker network create --internal` network via sandbox_network,
                # not `none`, which would also block the inbound port mapping.
                network_mode = self.config.get("sandbox_network", "bridge")
                run = self._run([
                    "docker", "run", "-d",
                    "-p", f"{self.port}:{self.port}",
                    "--name", CONTAINER_NAME,
                    f"--network={network_mode}",
                    IMAGE_TAG,
                ], timeout=60)
                if run.returncode != 0:
                    console.print(f"[yellow]  ⚠ docker run failed: {run.stderr.strip()[:300]}[/yellow]")
                    return None

            self.container_url = f"http://localhost:{self.port}"

            if self._wait_healthy(timeout_sec=60):
                console.print(f"[green]  ✓ Sandbox running at {self.container_url}[/green]")
                return self.container_url

            console.print("[yellow]  ⚠ Sandbox did not become healthy within 60s — tearing down.[/yellow]")
            self.teardown()
            return None

        except subprocess.TimeoutExpired:
            console.print("[yellow]  ⚠ Docker sandbox build/run timed out.[/yellow]")
            return None
        except Exception as e:
            console.print(f"[yellow]  ⚠ Docker sandbox failed: {e}[/yellow]")
            return None

    def _wait_healthy(self, timeout_sec: int = 60) -> bool:
        """Poll /health, falling back to the root path, until the sandbox
        responds or the container dies or the timeout elapses."""
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if not self.is_running():
                return False
            for path in ("/health", "/"):
                try:
                    with httpx.Client(timeout=3, verify=False) as client:
                        resp = client.get(f"{self.container_url}{path}")
                        if resp.status_code < 500:
                            return True
                except Exception:
                    continue
            time.sleep(2)
        return False

    def is_running(self) -> bool:
        """Check if the sandbox container (or compose stack) is currently active."""
        if not self.available:
            return False
        try:
            if self.uses_compose:
                result = self._run(
                    ["docker", "compose", "-f", str(self.compose_file), "ps", "--status", "running", "-q"],
                    timeout=15,
                )
                return bool(result.stdout.strip())

            result = subprocess.run(
                ["docker", "ps", "--filter", f"name=^{CONTAINER_NAME}$", "--format", "{{.Names}}"],
                capture_output=True, text=True, timeout=15,
            )
            return CONTAINER_NAME in result.stdout
        except Exception:
            return False

    def teardown(self, cleanup: bool = False):
        """Stop and remove the sandbox container (or compose stack).
        Set cleanup=True to also remove the built image."""
        if not self.available:
            return
        try:
            if self.uses_compose:
                self._run(["docker", "compose", "-f", str(self.compose_file), "down"], timeout=60)
            else:
                subprocess.run(["docker", "stop", CONTAINER_NAME], capture_output=True, timeout=30)
                subprocess.run(["docker", "rm", CONTAINER_NAME], capture_output=True, timeout=30)
            console.print("[dim]  Sandbox container stopped.[/dim]")

            if cleanup and not self.uses_compose:
                subprocess.run(["docker", "rmi", "-f", IMAGE_TAG], capture_output=True, timeout=30)
        except Exception:
            pass
