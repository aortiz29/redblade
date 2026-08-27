"""Source code ingestion — clone git repos, extract zips, copy local folders."""

import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from rich.console import Console

console = Console()


class SourceIngestion:
    """Handles acquiring source code from various inputs."""

    def __init__(self, source: str, work_dir: Path | None = None):
        self.source = source
        self.work_dir = work_dir or Path(tempfile.mkdtemp(prefix="redblade-"))
        self.source_dir: Path | None = None

    def acquire(self) -> Path:
        """Acquire source code and return path to the directory."""
        source = self.source.strip()

        if source.endswith(".zip") or source.endswith(".tar.gz"):
            self.source_dir = self._extract_archive(source)
        elif source.startswith("http://") or source.startswith("https://") or source.startswith("git@"):
            if source.endswith(".git") or "github.com" in source or "gitlab" in source or "git." in source:
                self.source_dir = self._clone_git(source)
            else:
                # It's a URL target, not a source code repo — no code to acquire
                console.print(f"[yellow]Source is a URL target, not a code repo. "
                              f"Skipping code acquisition.[/yellow]")
                self.source_dir = self.work_dir
        elif Path(source).is_dir():
            self.source_dir = self._copy_local(source)
        elif Path(source).is_file():
            self.source_dir = self._extract_archive(source)
        else:
            console.print(f"[bold red]✗[/bold red] Cannot determine source type: {source}")
            self.source_dir = self.work_dir

        console.print(f"[green]✓[/green] Source acquired → {self.source_dir}")
        return self.source_dir

    def _clone_git(self, url: str) -> Path:
        """Clone a git repository. Uses system git credential helper."""
        target_dir = self.work_dir / "source"
        console.print(f"[cyan]Cloning {url}...[/cyan]")
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", url, str(target_dir)],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
        except subprocess.CalledProcessError as e:
            console.print(f"[bold red]✗ Git clone failed:[/bold red] {e.stderr}")
            raise
        except subprocess.TimeoutExpired:
            console.print("[bold red]✗ Git clone timed out (120s)[/bold red]")
            raise
        return target_dir

    def _extract_archive(self, path: str) -> Path:
        """Extract a zip or tar.gz archive."""
        target_dir = self.work_dir / "source"
        target_dir.mkdir(parents=True, exist_ok=True)
        archive_path = Path(path)

        console.print(f"[cyan]Extracting {archive_path.name}...[/cyan]")

        if archive_path.suffix == ".zip":
            with zipfile.ZipFile(archive_path, "r") as zf:
                zf.extractall(target_dir)
        elif path.endswith(".tar.gz") or path.endswith(".tgz"):
            import tarfile
            with tarfile.open(archive_path, "r:gz") as tf:
                tf.extractall(target_dir)
        else:
            console.print(f"[bold red]✗ Unsupported archive format: {archive_path.suffix}[/bold red]")
            raise ValueError(f"Unsupported archive: {archive_path.suffix}")

        # If the archive extracted into a single subdirectory, use that
        contents = list(target_dir.iterdir())
        if len(contents) == 1 and contents[0].is_dir():
            return contents[0]

        return target_dir

    def _copy_local(self, path: str) -> Path:
        """Copy a local directory to the work area."""
        target_dir = self.work_dir / "source"
        console.print(f"[cyan]Copying {path}...[/cyan]")
        shutil.copytree(path, target_dir, dirs_exist_ok=True)
        return target_dir

    def cleanup(self):
        """Remove temporary working directory."""
        if self.work_dir and self.work_dir.exists() and "redblade-" in str(self.work_dir):
            shutil.rmtree(self.work_dir, ignore_errors=True)
