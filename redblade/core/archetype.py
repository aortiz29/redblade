"""Archetype classifier — classifies the software type to generate tailored prompts.

Pattern from Argo: instead of one generic audit prompt, first classify what KIND
of software the target is (web API, CMS, plugin, CLI, LLM agent, mobile, data pipeline, etc.)
and then generate prompts specifically tailored for that archetype.

A REST API has different vulnerability patterns than a WordPress plugin,
which has different patterns than a CLI tool.
"""

from pathlib import Path

from rich.console import Console

from redblade.core.llm_client import LLMClient

console = Console()

# Archetype definitions with their security focus areas
ARCHETYPES = {
    "web-api": {
        "name": "Web API / REST / GraphQL",
        "focus": ["auth", "injection", "idor", "rate-limiting", "cors", "ssrf", "mass-assignment"],
        "description": "Backend API service exposing HTTP endpoints",
    },
    "web-app-fullstack": {
        "name": "Full-Stack Web Application",
        "focus": ["xss", "csrf", "session", "auth", "injection", "upload", "ssti"],
        "description": "Web app with server-rendered or SPA frontend + backend",
    },
    "cms-plugin": {
        "name": "CMS / Plugin / Extension",
        "focus": ["xss", "sqli", "rce", "upload", "auth-bypass", "privilege-escalation"],
        "description": "WordPress, Drupal, Joomla plugin or theme",
    },
    "library-sdk": {
        "name": "Library / SDK / Package",
        "focus": ["injection", "path-traversal", "deserialization", "prototype-pollution", "regex-dos"],
        "description": "Reusable library or SDK consumed by other applications",
    },
    "cli-tool": {
        "name": "CLI / Desktop Application",
        "focus": ["command-injection", "path-traversal", "credential-storage", "privilege-escalation"],
        "description": "Command-line tool or desktop application",
    },
    "mobile-app": {
        "name": "Mobile Application (Android/iOS)",
        "focus": ["insecure-storage", "cert-pinning", "deep-link-abuse", "binary-protection"],
        "description": "Android or iOS mobile application",
    },
    "agent-llm": {
        "name": "AI Agent / LLM Application",
        "focus": ["prompt-injection", "tool-abuse", "data-exfiltration", "auth-bypass"],
        "description": "LLM-powered agent, chatbot, or AI pipeline",
    },
    "data-pipeline": {
        "name": "Data / ML Pipeline",
        "focus": ["injection", "deserialization", "path-traversal", "ssrf", "credential-exposure"],
        "description": "ETL, data processing, or ML training pipeline",
    },
    "infrastructure": {
        "name": "Infrastructure / IaC / DevOps",
        "focus": ["misconfig", "secret-exposure", "privilege-escalation", "network-exposure"],
        "description": "Terraform, Kubernetes, Docker, CI/CD configuration",
    },
    "microservice": {
        "name": "Microservice / Distributed System",
        "focus": ["ssrf", "auth", "injection", "service-mesh-bypass", "event-poisoning"],
        "description": "Part of a microservice architecture with inter-service communication",
    },
}


class ArchetypeClassifier:
    """Classifies a software project into one or more archetypes."""

    def __init__(self, llm: LLMClient):
        self.llm = llm
        self.detected_archetypes: list[str] = []
        self.classification_reasoning: str = ""

    def classify(self, file_tree: str, languages: dict, sample_files: str = "") -> list[dict]:
        """Classify the project and return matching archetypes with their focus areas.

        Args:
            file_tree: The project's file/directory structure
            languages: Dict of {language: file_count}
            sample_files: Content of key files (package.json, Dockerfile, etc.)

        Returns:
            List of archetype dicts with name, focus areas, and reasoning
        """
        console.print("[bold cyan]  🏷️ Classifying software archetype...[/bold cyan]")

        archetype_list = "\n".join(
            f"- {key}: {a['name']} — {a['description']}"
            for key, a in ARCHETYPES.items()
        )

        system_prompt = (
            "You are a software architecture classifier. Given a project's file structure, "
            "languages, and sample files, determine what TYPE of software it is. "
            "A project can match multiple archetypes (e.g., a web-api + infrastructure)."
        )

        user_prompt = (
            f"## Project File Structure\n\n{file_tree}\n\n"
            f"## Languages\n\n{', '.join(f'{lang}: {count} files' for lang, count in languages.items())}\n\n"
        )
        if sample_files:
            user_prompt += f"## Key Files\n\n{sample_files}\n\n"

        user_prompt += (
            f"## Available Archetypes\n\n{archetype_list}\n\n"
            f"## Your Task\n\n"
            f"Classify this project. Select 1-3 archetypes that best describe it. "
            f"Respond ONLY with a JSON object:\n"
            f'```json\n{{"archetypes": ["web-api", "infrastructure"], '
            f'"reasoning": "This is a FastAPI backend with Docker and Terraform configs", '
            f'"primary": "web-api"}}\n```'
        )

        response = self.llm.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            phase_name="archetype-classifier",
            chunk_id=0,
            max_tokens=1000,
            temperature=0.2,
        )

        # Parse response
        result_archetypes = []
        if self.llm.mode == "api":
            try:
                import json
                start = response.find("{")
                end = response.rfind("}") + 1
                if start != -1 and end > start:
                    data = json.loads(response[start:end])
                    self.detected_archetypes = data.get("archetypes", ["web-api"])
                    self.classification_reasoning = data.get("reasoning", "")
            except (json.JSONDecodeError, ValueError):
                self.detected_archetypes = ["web-api"]  # Safe fallback

            for arch_key in self.detected_archetypes:
                if arch_key in ARCHETYPES:
                    result_archetypes.append(ARCHETYPES[arch_key])

            console.print(
                f"[green]  ✓ Archetype: {', '.join(self.detected_archetypes)} "
                f"— {self.classification_reasoning}[/green]"
            )
        else:
            # Manual mode: return all archetypes
            result_archetypes = list(ARCHETYPES.values())
            self.detected_archetypes = list(ARCHETYPES.keys())

        return result_archetypes


def get_archetype_focus_areas(archetypes: list[dict]) -> list[str]:
    """Merge focus areas from multiple archetypes, deduplicated."""
    focus = []
    seen = set()
    for arch in archetypes:
        for f in arch.get("focus", []):
            if f not in seen:
                focus.append(f)
                seen.add(f)
    return focus
