"""Phase 02 — Static Analysis: Multi-agent LLM code audit.

Pipeline (following Argo's pattern):
  1. Archetype Classification — classify software type → tailored prompts
  2. CVE/Advisory Research (Stage 0) — OSINT on target's vuln history
  3. Ground Truth Extraction — security invariants + false positive carve-outs
  4. Coordinator — analyze codebase and activate relevant specialist agents
  5. Specialist Agents — each hunts for ONE vulnerability class with deep expertise
  6. Completeness Critic — re-audit loop: "what did you miss?"
  7. Adversarial Validation — second agent tries to refute each finding
  8. Docs/VCS Corroboration — check if findings are already fixed or by-design
  9. SCA — dependency scanning for known CVEs
  10. Consolidation — merge, dedup, apply impact discipline, generate report
"""

import json
from pathlib import Path

from rich.console import Console

from redblade.phases.base import BasePhase
from redblade.core.ingestion import SourceIngestion
from redblade.core.file_scanner import FileScanner
from redblade.core.llm_client import LLMClient
from redblade.core.agents import SpecialistAgent, CoordinatorAgent, CompletenesssCritic
from redblade.core.archetype import ArchetypeClassifier, get_archetype_focus_areas
from redblade.core.cve_research import CVEResearcher
from redblade.core.sca import SCAScanner
from redblade.core.corroboration import Corroborator
from redblade.core.impact_discipline import (
    IMPACT_DISCIPLINE_BLOCK,
    load_accepted_risks,
    build_accepted_risks_block,
)

console = Console()

PROMPTS_DIR = Path(__file__).parent.parent / "prompts" / "static_analysis"
HUNTS_DIR = PROMPTS_DIR / "hunts"


class StaticAnalysisPhase(BasePhase):
    name = "static-analysis"
    number = 2
    filename = "02-static-analysis.md"
    requires_source_code = True
    requires_authorization = False
    dual_use = False

    def run(self):
        # 0. Setup
        ingestion = SourceIngestion(self.source)
        try:
            source_dir = ingestion.acquire()
        except Exception as e:
            console.print(f"[bold red]✗ Source acquisition failed: {e}[/bold red]")
            return

        scanner = FileScanner(source_dir)
        files = scanner.scan()

        if not files:
            console.print("[yellow]No source code files found.[/yellow]")
            ingestion.cleanup()
            return

        llm = LLMClient(
            mode=self.config.get("llm_mode", "hybrid"),
            output_dir=self.output_dir,
            phase_config=self.llm_phase_config(),
            llm_bridge=self.config.get("llm_bridge"),
            ledger=self.config.get("ledger"),
            scan_id=self.config.get("scan_id", 0),
        )

        # Load accepted risks
        accepted_risks = load_accepted_risks(self.config.get("accepted_risks", ""))
        accepted_risks_block = build_accepted_risks_block(accepted_risks)

        # ═══════════════════════════════════════════════
        # STEP 1: Archetype Classification
        # ═══════════════════════════════════════════════
        console.print("\n[bold]═══ Step 1: Archetype Classification ═══[/bold]")
        classifier = ArchetypeClassifier(llm)

        # Get sample config files for classification
        sample_files = self._get_sample_files(files)
        archetypes = classifier.classify(
            file_tree=scanner.get_file_tree(),
            languages=scanner.stats["languages"],
            sample_files=sample_files,
        )
        focus_areas = get_archetype_focus_areas(archetypes)

        # ═══════════════════════════════════════════════
        # STEP 2: CVE/Advisory Research (Stage 0)
        # ═══════════════════════════════════════════════
        console.print("\n[bold]═══ Step 2: CVE/Advisory Research ═══[/bold]")
        researcher = CVEResearcher()
        cve_results = researcher.research(
            project_name=self.target,
            repo_url=self.source if self.source.startswith("http") else "",
            technologies=[a.get("name", "") for a in archetypes],
        )
        cve_context = cve_results.get("summary", "")

        # ═══════════════════════════════════════════════
        # STEP 3: Build base system prompt with impact discipline
        # ═══════════════════════════════════════════════
        base_system = PROMPTS_DIR / "system.md"
        system_prompt = base_system.read_text(encoding="utf-8") if base_system.exists() else ""
        system_prompt += IMPACT_DISCIPLINE_BLOCK
        system_prompt += accepted_risks_block
        if cve_context:
            system_prompt += f"\n\n{cve_context}"

        # ═══════════════════════════════════════════════
        # STEP 4: Coordinator decides which specialists to activate
        # ═══════════════════════════════════════════════
        console.print("\n[bold]═══ Step 3: Coordinator Agent ═══[/bold]")

        # Build specialist agents from hunt skills
        specialists = self._build_specialists()

        coordinator = CoordinatorAgent(specialists=specialists, llm=llm)

        target_context = (
            f"Project: {self.target}\n"
            f"Archetypes: {', '.join(classifier.detected_archetypes)}\n"
            f"Languages: {', '.join(scanner.stats['languages'].keys())}\n"
            f"Files: {scanner.stats['code_files']} ({scanner.stats['total_lines']:,} lines)\n"
            f"Focus areas: {', '.join(focus_areas)}\n"
            f"File tree:\n{scanner.get_file_tree()}"
        )

        coordinator.analyze_and_activate(
            system_prompt="You are a security assessment coordinator. Decide which specialist agents to activate based on the target's characteristics.",
            target_context=target_context,
        )

        # ═══════════════════════════════════════════════
        # STEP 5: Run activated specialist agents
        # ═══════════════════════════════════════════════
        console.print("\n[bold]═══ Step 4: Specialist Agents ═══[/bold]")
        chunks = scanner.build_context_chunks(max_tokens_per_chunk=80000)
        all_findings = []

        for i, chunk in enumerate(chunks):
            console.print(
                f"\n[cyan]  Chunk {i + 1}/{len(chunks)} "
                f"({len(chunk)} files, {sum(f['lines'] for f in chunk):,} lines)[/cyan]"
            )

            user_prompt = self._build_code_prompt(chunk, scanner)

            findings = coordinator.run_activated(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                chunk_id=i,
            )
            all_findings.extend(findings)

        # ═══════════════════════════════════════════════
        # STEP 6: Completeness Critic
        # ═══════════════════════════════════════════════
        if all_findings and llm.returns_real_response:
            console.print("\n[bold]═══ Step 5: Completeness Critic ═══[/bold]")
            critic = CompletenesssCritic(llm=llm, max_passes=2)

            # Use first chunk for critic context (most important files)
            if chunks:
                critic_context = self._build_code_prompt(chunks[0], scanner)
                new_findings = critic.critique(
                    system_prompt=system_prompt,
                    code_context=critic_context,
                    existing_findings=all_findings,
                )
                all_findings.extend(new_findings)

        # ═══════════════════════════════════════════════
        # STEP 7: Adversarial Validation
        # ═══════════════════════════════════════════════
        if all_findings and llm.returns_real_response:
            console.print("\n[bold]═══ Step 6: Adversarial Validation ═══[/bold]")
            adversarial_prompt_path = PROMPTS_DIR / "adversarial.md"
            adversarial_prompt = adversarial_prompt_path.read_text(encoding="utf-8") if adversarial_prompt_path.exists() else ""
            adversarial_prompt += IMPACT_DISCIPLINE_BLOCK

            validation_user = (
                "Review and validate these findings. "
                "Return only CONFIRMED and LIKELY findings.\n\n"
                f"```json\n{json.dumps(all_findings, indent=2)}\n```"
            )

            validation_response = llm.analyze(
                system_prompt=adversarial_prompt,
                user_prompt=validation_user,
                phase_name="adversarial-validation",
                chunk_id=0,
                max_tokens=8000,
            )

            validated = llm.parse_findings_from_response(validation_response)
            if validated:
                refuted = len(all_findings) - len(validated)
                console.print(
                    f"[green]  ✓ Validation: {len(all_findings)} → {len(validated)} "
                    f"({refuted} refuted)[/green]"
                )
                all_findings = validated

        # ═══════════════════════════════════════════════
        # STEP 8: Docs/VCS Corroboration
        # ═══════════════════════════════════════════════
        if all_findings:
            console.print("\n[bold]═══ Step 7: Corroboration ═══[/bold]")
            corroborator = Corroborator(llm=llm, source_dir=source_dir)
            all_findings = corroborator.corroborate(
                findings=all_findings,
                accepted_risks=accepted_risks,
            )

        # ═══════════════════════════════════════════════
        # STEP 9: SCA (Software Composition Analysis)
        # ═══════════════════════════════════════════════
        console.print("\n[bold]═══ Step 8: SCA (Dependency Scanning) ═══[/bold]")
        sca = SCAScanner(source_dir)
        sca_findings = sca.scan()
        all_findings.extend(sca_findings)

        # ═══════════════════════════════════════════════
        # STEP 10: Consolidation
        # ═══════════════════════════════════════════════
        console.print("\n[bold]═══ Step 9: Consolidation ═══[/bold]")

        # Dedup by title + location
        seen = set()
        unique_findings = []
        for f in all_findings:
            key = f"{f.get('title', '')}|{f.get('location', '')}"
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        # Add to phase findings
        for f in unique_findings:
            status = f.get("corroboration_status", "")
            verdict = f.get("verdict", "")
            annotation = ""
            if status:
                annotation += f" [{status}]"
            if verdict:
                annotation += f" [{verdict}]"

            self.add_finding(
                title=f"{f.get('title', 'Unnamed')}{annotation}",
                severity=f.get("severity", "MEDIUM"),
                description=(
                    f"**Category:** {f.get('category', 'N/A')} | "
                    f"**CWE:** {f.get('cwe', 'N/A')}\n\n"
                    f"{f.get('description', '')}"
                    + (f"\n\n**Validation:** {f.get('validation_notes', '')}" if f.get("validation_notes") else "")
                    + (f"\n\n**Corroboration:** {f.get('corroboration_notes', '')}" if f.get("corroboration_notes") else "")
                ),
                location=f.get("location", ""),
                evidence=f.get("evidence", ""),
                remediation=f.get("remediation", ""),
            )

        # Summary
        console.print(
            f"\n[bold green]  Static analysis complete: {len(unique_findings)} validated findings "
            f"({len(sca_findings)} from SCA)[/bold green]"
        )

        # Save raw findings
        raw_path = self.output_dir / "02-static-analysis-raw.json"
        raw_path.write_text(
            json.dumps(unique_findings, indent=2, default=str), encoding="utf-8"
        )

        ingestion.cleanup()

    def _build_specialists(self) -> list[SpecialistAgent]:
        """Build specialist agents from hunt skill files."""
        specialists = []

        hunt_skills = {
            "sqli": "SQL Injection — parameterized query bypass, ORM raw queries, blind/time-based",
            "xss": "Cross-Site Scripting — reflected, stored, DOM-based, framework-specific escaping",
            "rce": "Remote Code Execution — eval, exec, subprocess, child_process, system calls",
            "ssrf": "Server-Side Request Forgery — URL manipulation, redirect chains, IMDS access",
            "idor": "Insecure Direct Object Reference — missing ownership checks, sequential IDs",
            "xxe": "XML External Entity — unsafe XML parsing, OOB data exfiltration",
            "ssti": "Server-Side Template Injection — Jinja2, Twig, Freemarker, Thymeleaf",
            "auth": "Authentication Flaws — JWT none/weak, session fixation, OAuth redirect, MFA bypass",
            "crypto": "Cryptographic Issues — hardcoded secrets, weak algorithms, insecure random",
            "path-traversal": "Path Traversal / LFI — file read/write with user-controlled paths",
            "file-upload": "File Upload — extension bypass, content-type spoofing, webshell upload",
            "injection-other": "Other Injection — LDAP, NoSQL, command, header, GraphQL injection",
            "business-logic": "Business Logic — race conditions, mass assignment, privilege escalation",
            "deserialization": "Insecure Deserialization — pickle, ObjectInputStream, BinaryFormatter",
            "cors": "CORS Misconfiguration — wildcard origins, credential reflection",
            "csrf": "Cross-Site Request Forgery — missing tokens, SameSite bypass",
            "graphql": "GraphQL Security — introspection, batch queries, depth attacks",
            "websocket": "WebSocket Security — hijacking, missing auth, injection via WS",
            "race-condition": "Race Conditions — TOCTOU, parallel request abuse, double-spend",
            "cache-poison": "Cache Poisoning — unkeyed headers, cache deception",
            "http-smuggling": "HTTP Request Smuggling — CL.TE, TE.CL, TE.TE variants",
            "open-redirect": "Open Redirect — URL manipulation, redirect chains to token theft",
            "session": "Session Management — fixation, hijacking, JWT flaws, cookie security",
            "error-handling": "Error Handling — stack traces, debug pages, info disclosure",
        }

        for skill_name, description in hunt_skills.items():
            skill_path = HUNTS_DIR / f"hunt-{skill_name}.md"
            specialists.append(SpecialistAgent(
                name=skill_name,
                skill_path=skill_path,
                description=description,
            ))

        return specialists

    def _build_code_prompt(self, files: list[dict], scanner: FileScanner) -> str:
        """Build user prompt with code files."""
        parts = [
            "# Source Code Security Audit",
            "",
            f"Languages: {', '.join(scanner.stats['languages'].keys())}",
            f"Total files: {scanner.stats['code_files']}",
            "",
            "## Files to Audit",
            "",
        ]

        for f in files:
            parts.append(f"### {f['path']} ({f['language']}, {f['lines']} lines)")
            parts.append(f"```{f['extension'].lstrip('.')}")
            parts.append(f["content"])
            parts.append("```")
            parts.append("")

        return "\n".join(parts)

    def _get_sample_files(self, files: list[dict]) -> str:
        """Get content of key config files for archetype classification."""
        config_files = [
            "package.json", "pyproject.toml", "requirements.txt", "setup.py",
            "Dockerfile", "docker-compose.yml", "Makefile", "pom.xml",
            "build.gradle", "Cargo.toml", "go.mod", "Gemfile",
            ".env.example", "terraform.tf", "serverless.yml",
        ]

        samples = []
        for f in files:
            filename = Path(f["path"]).name
            if filename in config_files:
                content = f["content"][:2000]  # Truncate
                samples.append(f"### {f['path']}\n```\n{content}\n```")

        return "\n\n".join(samples[:5])  # Max 5 samples
