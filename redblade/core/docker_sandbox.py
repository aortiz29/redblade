"""Docker sandbox for safe DAST testing.

Builds and runs the target application in an isolated Docker container
so that pentest payloads can be tested safely without affecting live systems.

Pattern from Strix + Argo runtime verification:
1. Detect Dockerfile or docker-compose.yml in source
2. Build the image in isolated network
3. Run the container
4. Execute pentest against localhost:{port}
5. Tear down after testing

This module is OPTIONAL — if Docker is not available or not configured,
pentest runs directly against the target URL (with guardrail authorization).
"""

from pathlib import Path
from rich.console import Console

console = Console()


class DockerSandbox:
    """Manages Docker container lifecycle for DAST testing."""

    def __init__(self, source_dir: Path, config: dict | None = None):
        self.source_dir = source_dir
        self.config = config or {}
        self.container_id: str = ""
        self.container_url: str = ""
        self.available = False

        # Check if Docker is available
        try:
            import docker

            self.client = docker.from_env()
            self.client.ping()
            self.available = True
            console.print("[green]  ✓ Docker available[/green]")
        except Exception as e:
            console.print(f"[yellow]  ⚠ Docker not available: {e}[/yellow]")
            console.print("[yellow]  Pentest will run against live target URL.[/yellow]")

    def build_and_run(self) -> str | None:
        """Build and start the target in a Docker container. Returns localhost URL or None."""
        if not self.available:
            return None

        # Check for Dockerfile
        dockerfile = self.source_dir / "Dockerfile"
        compose_file = self.source_dir / "docker-compose.yml"

        if not dockerfile.exists() and not compose_file.exists():
            console.print("[dim]  No Dockerfile or docker-compose.yml found. Skipping sandbox.[/dim]")
            return None

        console.print("[cyan]  Building Docker sandbox...[/cyan]")

        try:
            if compose_file.exists():
                # Use docker-compose (via subprocess for simplicity)
                import subprocess

                subprocess.run(
                    ["docker", "compose", "-f", str(compose_file), "up", "-d", "--build"],
                    cwd=str(self.source_dir),
                    capture_output=True,
                    timeout=300,
                )
                self.container_url = "http://localhost:8080"  # Default
            else:
                # Build from Dockerfile
                image, _ = self.client.images.build(
                    path=str(self.source_dir),
                    tag="redblade-sandbox:latest",
                    rm=True,
                )
                container = self.client.containers.run(
                    "redblade-sandbox:latest",
                    detach=True,
                    ports={"8080/tcp": 8080},
                    network_mode=self.config.get("network", "none"),
                    remove=True,
                )
                self.container_id = container.id
                self.container_url = "http://localhost:8080"

            console.print(f"[green]  ✓ Sandbox running at {self.container_url}[/green]")
            return self.container_url

        except Exception as e:
            console.print(f"[yellow]  ⚠ Docker sandbox failed: {e}[/yellow]")
            return None

    def teardown(self):
        """Stop and remove the sandbox container."""
        if self.container_id and self.available:
            try:
                container = self.client.containers.get(self.container_id)
                container.stop(timeout=5)
                console.print("[dim]  Sandbox container stopped.[/dim]")
            except Exception:
                pass


class BrowserTester:
    """Browser-based testing for client-side vulnerabilities using Playwright.

    Tests for: DOM XSS, client-side injection, clickjacking, open redirects
    in the browser context.

    Requires: playwright package + browser binaries (playwright install chromium)
    """

    def __init__(self):
        self.available = False
        try:
            import playwright

            self.available = True
        except ImportError:
            console.print("[dim]  Playwright not available. Skipping browser tests.[/dim]")

    def test_dom_xss(self, url: str, payloads: list[str]) -> list[dict]:
        """Test for DOM-based XSS by injecting payloads and checking execution."""
        if not self.available:
            return []
        # Implementation in future version
        raise NotImplementedError("Browser testing will be implemented in a future version.")
