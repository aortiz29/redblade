"""Impact discipline — prevents over-claiming severity and inflating impact.

Pattern from Argo: injected into ALL audit prompts to prevent the LLM from:
1. Claiming IMDS/SSRF reachability without evidence
2. Treating admin-does-admin-thing as a vulnerability
3. Reflexively escalating severity without proof
4. Reporting accepted-by-design behaviors as bugs

This is a TEXT BLOCK that gets injected into every system prompt.
"""

from pathlib import Path

from rich.console import Console

console = Console()

# This block is ALWAYS injected into every audit/validation prompt
IMPACT_DISCIPLINE_BLOCK = """
## Impact Discipline Rules (MANDATORY — DO NOT VIOLATE)

When assessing vulnerabilities, you MUST follow these impact discipline rules:

### Severity Assignment
- CRITICAL: You MUST demonstrate full exploit chain. "Could lead to RCE" is not CRITICAL unless you show HOW.
- HIGH: The exploit path must be realistic, not theoretical. "An attacker could..." needs specifics.
- Do NOT reflexively escalate: finding an SSRF does NOT automatically mean cloud metadata access — you must show the path to IMDS (169.254.169.254) is reachable and not blocked.
- Do NOT assume network topology: internal services, databases, and cloud metadata may not be reachable from the SSRF context.

### False Positive Prevention
- "An admin can do admin things" is NOT a vulnerability — it's by design.
- Missing rate limiting is INFO, not HIGH, unless you demonstrate a specific abuse scenario.
- Missing security headers on non-sensitive endpoints are LOW/INFO, not MEDIUM.
- CORS with specific allowed origins is NOT a vulnerability.
- Self-XSS (user can only XSS themselves) is INFO at best.

### Evidence Requirements
- Every finding MUST include the specific code location (file:line).
- Every finding MUST include a realistic exploit scenario, not just "this is vulnerable."
- If you cannot demonstrate the exploit path, downgrade severity.
- "Hardcoded secret" findings MUST verify the secret is actually used (not a test/example value).

### What NOT to Report
- Vulnerabilities in test files (unless they run in production)
- Vulnerabilities in commented-out code
- Deprecated code that is no longer reachable
- Known intentional behaviors documented in the code
"""


def load_accepted_risks(filepath: str) -> list[str]:
    """Load accepted risks from a file (one per line or bullet point)."""
    if not filepath:
        return []

    path = Path(filepath)
    if not path.exists():
        console.print(f"[yellow]  ⚠ Accepted risks file not found: {filepath}[/yellow]")
        return []

    content = path.read_text(encoding="utf-8")
    risks = []

    for line in content.splitlines():
        line = line.strip().lstrip("-*•").strip()
        if line and not line.startswith("#"):
            risks.append(line)

    if risks:
        console.print(f"[dim]  Loaded {len(risks)} accepted risks from {filepath}[/dim]")

    return risks


def build_accepted_risks_block(risks: list[str]) -> str:
    """Build a text block for injection into prompts."""
    if not risks:
        return ""

    lines = [
        "\n## Accepted Risks (DO NOT REPORT THESE)",
        "",
        "The following behaviors are known, accepted, and by-design. "
        "Do NOT report them as vulnerabilities:",
        "",
    ]
    for risk in risks:
        lines.append(f"- {risk}")
    lines.append("")

    return "\n".join(lines)
