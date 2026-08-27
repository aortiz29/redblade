"""Source code file scanner — find and filter relevant code files."""

from pathlib import Path

from rich.console import Console

console = Console()

# Extensions grouped by language family
CODE_EXTENSIONS = {
    # Web backend
    ".py": "Python",
    ".rb": "Ruby",
    ".php": "PHP",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".scala": "Scala",
    ".cs": "C#",
    ".fs": "F#",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".erl": "Erlang",
    # Web frontend / full-stack
    ".js": "JavaScript",
    ".jsx": "JavaScript/React",
    ".ts": "TypeScript",
    ".tsx": "TypeScript/React",
    ".vue": "Vue",
    ".svelte": "Svelte",
    # Mobile
    ".swift": "Swift",
    ".m": "Objective-C",
    ".dart": "Dart",
    # Systems
    ".c": "C",
    ".cpp": "C++",
    ".cc": "C++",
    ".h": "C/C++ Header",
    ".hpp": "C++ Header",
    # Config / IaC
    ".yaml": "YAML",
    ".yml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".tf": "Terraform",
    ".hcl": "HCL",
    # Web
    ".html": "HTML",
    ".xml": "XML",
    ".sql": "SQL",
    # Shell
    ".sh": "Shell",
    ".bash": "Bash",
    ".ps1": "PowerShell",
    ".bat": "Batch",
}

# Directories to always skip
SKIP_DIRS = {
    "node_modules", ".git", ".svn", ".hg", "__pycache__", ".tox",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "venv", ".venv",
    "env", ".env", "dist", "build", ".next", ".nuxt", "target",
    "bin", "obj", ".idea", ".vscode", "vendor", "Pods",
    "coverage", ".coverage", "htmlcov", ".terraform",
    "migrations", "__snapshots__", ".cache",
}

# Files to always skip
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Pipfile.lock", "poetry.lock", "composer.lock",
    "Cargo.lock", "Gemfile.lock", "go.sum",
}

# Max file size to analyze (500KB)
MAX_FILE_SIZE = 500 * 1024


class FileScanner:
    """Scan a source directory and return relevant code files."""

    def __init__(self, source_dir: Path):
        self.source_dir = source_dir
        self.files: list[dict] = []
        self.stats: dict = {
            "total_files": 0,
            "code_files": 0,
            "skipped_files": 0,
            "languages": {},
            "total_lines": 0,
        }

    def scan(self) -> list[dict]:
        """Scan the source directory and return list of code file info dicts."""
        self.files = []

        for path in sorted(self.source_dir.rglob("*")):
            if not path.is_file():
                continue

            # Skip excluded directories
            if any(skip in path.parts for skip in SKIP_DIRS):
                continue

            # Skip excluded files
            if path.name in SKIP_FILES:
                continue

            self.stats["total_files"] += 1

            # Check extension
            ext = path.suffix.lower()
            if ext not in CODE_EXTENSIONS:
                self.stats["skipped_files"] += 1
                continue

            # Check file size
            if path.stat().st_size > MAX_FILE_SIZE:
                self.stats["skipped_files"] += 1
                continue

            # Read file
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                self.stats["skipped_files"] += 1
                continue

            language = CODE_EXTENSIONS[ext]
            line_count = content.count("\n") + 1
            relative_path = str(path.relative_to(self.source_dir))

            self.files.append({
                "path": relative_path,
                "absolute_path": str(path),
                "language": language,
                "extension": ext,
                "lines": line_count,
                "size": path.stat().st_size,
                "content": content,
            })

            self.stats["code_files"] += 1
            self.stats["total_lines"] += line_count
            self.stats["languages"][language] = self.stats["languages"].get(language, 0) + 1

        console.print(f"[green]✓[/green] Scanned {self.stats['code_files']} code files "
                      f"({self.stats['total_lines']:,} lines) in {len(self.stats['languages'])} languages")

        return self.files

    def get_file_tree(self) -> str:
        """Return a text representation of the file tree."""
        lines = []
        for f in self.files:
            lines.append(f"  {f['path']} ({f['language']}, {f['lines']} lines)")
        return "\n".join(lines)

    def get_files_by_language(self, language: str) -> list[dict]:
        """Filter files by language."""
        return [f for f in self.files if f["language"] == language]

    def get_priority_files(self) -> list[dict]:
        """Return files most likely to contain endpoints and security-relevant code.

        Priority: route definitions, controllers, API handlers, auth modules,
        config files, middleware, models with validation.
        """
        priority_keywords = [
            "route", "router", "controller", "handler", "view", "endpoint",
            "api", "auth", "login", "session", "token", "jwt", "oauth",
            "middleware", "filter", "interceptor", "guard",
            "config", "settings", "env", "secret",
            "model", "schema", "serializer", "validator",
            "upload", "file", "download",
            "admin", "user", "permission", "role",
            "database", "db", "query", "sql",
            "webhook", "callback", "notify",
            "payment", "billing", "checkout",
        ]

        priority = []
        normal = []

        for f in self.files:
            path_lower = f["path"].lower()
            content_preview = f["content"][:500].lower()

            is_priority = any(kw in path_lower or kw in content_preview for kw in priority_keywords)

            if is_priority:
                priority.append(f)
            else:
                normal.append(f)

        return priority + normal

    def build_context_chunks(self, max_tokens_per_chunk: int = 80000) -> list[list[dict]]:
        """Split files into chunks that fit within LLM context limits.

        Estimates ~4 chars per token. Groups files to stay under the limit.
        """
        chunks: list[list[dict]] = []
        current_chunk: list[dict] = []
        current_size = 0
        max_chars = max_tokens_per_chunk * 4

        for f in self.get_priority_files():
            file_chars = len(f["content"]) + len(f["path"]) + 100  # overhead
            if current_size + file_chars > max_chars and current_chunk:
                chunks.append(current_chunk)
                current_chunk = []
                current_size = 0
            current_chunk.append(f)
            current_size += file_chars

        if current_chunk:
            chunks.append(current_chunk)

        return chunks
