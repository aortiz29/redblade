"""Guardrail engine — enforces authorization and human approval for dangerous actions.

Three levels:
  Level 1 (Passive): No authorization needed. Phases 01-04, 06.
  Level 2 (Active): Authorization required once at phase start. Phases 05, 07, 08, 09.
  Level 3 (Destructive): Authorization required PER ACTION. Phases 10, 11.

The golden rule: Redblade NEVER modifies a target without explicit human approval.
"""

from enum import IntEnum
from rich.console import Console
from rich.prompt import Confirm
from rich.panel import Panel

console = Console()


class GuardrailLevel(IntEnum):
    PASSIVE = 1
    ACTIVE = 2
    DESTRUCTIVE = 3


# Actions that ALWAYS require individual approval (Level 3)
DESTRUCTIVE_ACTIONS = {
    "change_password",
    "create_user",
    "delete_user",
    "modify_database",
    "write_file_on_target",
    "execute_destructive_exploit",
    "send_email_from_target",
    "modify_firewall_rules",
    "modify_acl",
    "revoke_tokens",
    "revoke_sessions",
    "install_persistence",
    "create_scheduled_task",
    "create_backdoor",
    "modify_registry",
    "modify_config_on_target",
    "exfiltrate_data",
    "deploy_payload",
}

# Actions that are read-only but still active (Level 2)
ACTIVE_ACTIONS = {
    "send_http_payload",
    "scan_ports_active",
    "brute_force_directories",
    "fuzz_parameters",
    "send_dns_queries_active",
    "execute_readonly_exploit",
    "run_nuclei_scan",
    "run_openvas_scan",
    "run_bloodhound_collection",
    "crawl_website",
}


class GuardrailEngine:
    """Enforces guardrails based on phase level and action type."""

    def __init__(self, level: int = 1, phase_name: str = "", interactive: bool = True, approval_bridge=None):
        self.level = GuardrailLevel(level)
        self.phase_name = phase_name
        self.interactive = interactive
        self.phase_authorized = False
        self._denied_all = False
        # When set (Web UI runs), approvals are requested through this bridge
        # instead of a terminal prompt — see redblade.web.bridge.WebGuardrailBridge.
        self.approval_bridge = approval_bridge

    def authorize_phase(self) -> bool:
        """Request authorization to start an active/destructive phase.

        Called once at the start of Level 2 and Level 3 phases.
        Level 1 phases skip this automatically.
        """
        if self.level == GuardrailLevel.PASSIVE:
            self.phase_authorized = True
            return True

        if self.approval_bridge is not None:
            self.phase_authorized = self.approval_bridge.request_phase_approval(
                phase_name=self.phase_name, level=int(self.level)
            )
            return self.phase_authorized

        if not self.interactive:
            console.print(
                f"[bold red]✗ Phase '{self.phase_name}' requires authorization "
                f"but running in non-interactive mode.[/bold red]"
            )
            return False

        # Show warning
        if self.level == GuardrailLevel.DESTRUCTIVE:
            console.print(Panel(
                f"[bold red]⚠️  DESTRUCTIVE PHASE — Level 3 Guardrail[/bold red]\n\n"
                f"Phase: [bold]{self.phase_name}[/bold]\n\n"
                f"This phase can MODIFY the target system.\n"
                f"Each individual action will require your approval.\n\n"
                f"[bold red]NEVER changes passwords, creates users, modifies databases,\n"
                f"or executes destructive exploits without your explicit approval.[/bold red]\n\n"
                f"[yellow]Ensure you have written authorization to test this target.[/yellow]",
                title="🛡️ REDBLADE GUARDRAIL",
                border_style="red",
            ))
        else:
            console.print(Panel(
                f"[bold yellow]⚠️  ACTIVE PHASE — Level 2 Guardrail[/bold yellow]\n\n"
                f"Phase: [bold]{self.phase_name}[/bold]\n\n"
                f"This phase will send active requests to the target.\n"
                f"Actions include: scanning, fuzzing, sending payloads.\n\n"
                f"[yellow]Ensure you have authorization to test this target.[/yellow]",
                title="🛡️ REDBLADE GUARDRAIL",
                border_style="yellow",
            ))

        self.phase_authorized = Confirm.ask(
            f"Do you authorize phase '{self.phase_name}'?"
        )

        if self.phase_authorized:
            console.print(f"[green]✓ Phase '{self.phase_name}' authorized.[/green]\n")
        else:
            console.print(f"[red]✗ Phase '{self.phase_name}' denied. Skipping.[/red]\n")

        return self.phase_authorized

    def authorize_action(
        self,
        action: str,
        target: str,
        description: str,
        impact: str = "UNKNOWN",
        reversible: bool = False,
    ) -> bool:
        """Request authorization for a specific action (Level 3 only).

        Level 1: always allowed.
        Level 2: allowed if phase was authorized.
        Level 3: requires individual approval for destructive actions.
        """
        if self._denied_all:
            return False

        if self.level == GuardrailLevel.PASSIVE:
            return True

        if self.level == GuardrailLevel.ACTIVE:
            return self.phase_authorized

        # Level 3 — check if this is a destructive action
        if action not in DESTRUCTIVE_ACTIONS:
            # Active but not destructive — allowed if phase is authorized
            return self.phase_authorized

        if self.approval_bridge is not None:
            approved = self.approval_bridge.request_action_approval(
                action=action, target=target, description=description,
                impact=impact, reversible=reversible,
            )
            if approved is None:
                self._denied_all = True
                return False
            return approved

        if not self.interactive:
            console.print(
                f"[bold red]✗ Action '{action}' requires approval "
                f"but running in non-interactive mode. Denied.[/bold red]"
            )
            return False

        # Show action approval dialog
        console.print(Panel(
            f"[bold red]🔴 AUTHORIZATION REQUIRED[/bold red]\n\n"
            f"[bold]Action:[/bold] {action}\n"
            f"[bold]Target:[/bold] {target}\n"
            f"[bold]Description:[/bold] {description}\n"
            f"[bold]Impact:[/bold] {impact}\n"
            f"[bold]Reversible:[/bold] {'Yes' if reversible else 'NO'}",
            title="🛡️ ACTION APPROVAL",
            border_style="red",
        ))

        console.print("  [1] Approve this action")
        console.print("  [2] Deny this action")
        console.print("  [3] Deny ALL remaining actions and stop phase")

        while True:
            choice = console.input("\n  Your choice [1/2/3]: ").strip()
            if choice == "1":
                console.print(f"[green]  ✓ Action approved: {action}[/green]\n")
                return True
            elif choice == "2":
                console.print(f"[yellow]  ✗ Action denied: {action}[/yellow]\n")
                return False
            elif choice == "3":
                console.print(f"[red]  ✗ All remaining actions denied. Stopping phase.[/red]\n")
                self._denied_all = True
                return False
            else:
                console.print("  [dim]Please enter 1, 2, or 3[/dim]")

    def log_action(self, action: str, target: str, approved: bool, result: str = ""):
        """Log an action and its approval status for the audit trail."""
        status = "APPROVED" if approved else "DENIED"
        console.print(
            f"[dim]  [{self.phase_name}] {status}: {action} → {target}"
            f"{' → ' + result if result else ''}[/dim]"
        )
