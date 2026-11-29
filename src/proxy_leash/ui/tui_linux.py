"""Interactive Rich TUI wizard (5-item control panel) for Linux and terminal usage."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from proxy_leash import __version__
from proxy_leash.constants import APP_DISPLAY_NAME, GEO_PRESET_BUNDLE
from proxy_leash.core.config import ConfigError
from proxy_leash.core.geoip import parse_geo_policy_input
from proxy_leash.core.models import (
    GeoFencingConfig,
    ProxyConfig,
    ProxyProtocol,
    ShieldConfig,
    TargetsConfig,
)

if TYPE_CHECKING:
    from proxy_leash.core.orchestrator import (
        HealthReport,
        OperationReport,
        ShieldOrchestrator,
    )


def render_operation_report(console: Console, report: OperationReport) -> None:
    """Display an OperationReport as a clean Rich status table."""
    style = "bold green" if report.success else "bold red"
    console.print(Panel(report.summary, title=APP_DISPLAY_NAME, border_style=style))

    if report.checks:
        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("Check", style="bold")
        table.add_column("Status", width=8)
        table.add_column("Details")
        for check in report.checks:
            badge = "[green]PASS[/green]" if check.passed else "[red]FAIL[/red]"
            table.add_row(check.name, badge, check.detail)
        console.print(table)

    for warning in report.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warning}")


def render_health_report(console: Console, health: HealthReport) -> None:
    """Display a comprehensive Health Check report."""
    status_str = (
        "[bold green]PROTECTED (OK)[/bold green]"
        if health.overall_ok
        else "[bold red]ATTENTION REQUIRED[/bold red]"
    )
    if not health.config.enabled:
        status_str = "[bold yellow]PAUSED[/bold yellow]"

    summary = (
        f"State: {status_str}\n"
        f"Proxy: {health.config.proxy.client} ({health.config.proxy.url}) | "
        f"Reachable: {'Yes' if health.proxy_reachable else 'No'}\n"
        f"Geo-Fencing: policy={health.config.geo_fencing.policy}, "
        f"allowed={health.config.geo_fencing.allowed_countries}, "
        f"blocked={health.config.geo_fencing.blocked_countries}"
    )
    console.print(Panel(summary, title=f"{APP_DISPLAY_NAME} Diagnostics", border_style="cyan"))

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("Check", style="bold")
    table.add_column("Status", width=8)
    table.add_column("Details")
    for check in health.checks:
        badge = "[green]PASS[/green]" if check.passed else "[red]FAIL[/red]"
        table.add_row(check.name, badge, check.detail)
    console.print(table)

    console.print(f"\n[bold]Protected binaries ({len(health.protected_executables)}):[/bold]")
    if health.protected_executables:
        for exe in health.protected_executables:
            console.print(f"  - {exe}")
    else:
        console.print("  [dim](none discovered)[/dim]")

    console.print(f"\n[bold]Active monitored processes ({len(health.running_targets)}):[/bold]")
    if health.running_targets:
        for target in health.running_targets:
            console.print(
                f"  - PID {target.snapshot.pid} [{target.kind.value}] {target.snapshot.name}"
            )
    else:
        console.print("  [dim](none running)[/dim]")


def _wizard_configure(console: Console, orchestrator: ShieldOrchestrator) -> None:
    console.print("\n[bold cyan]=== 1. Install / Configure Protection ===[/bold cyan]")
    env = orchestrator.inspect_environment()
    current = orchestrator.config_manager.load_or_default()

    # Step 1: Target selection
    console.print("\nSelect protection targets:")
    console.print("  [1] Both Claude Desktop + VS Code Claude Code (recommended)")
    console.print("  [2] Claude Desktop only")
    console.print("  [3] VS Code Claude Code extension only")
    target_choice = Prompt.ask("Target mode", choices=["1", "2", "3"], default="1")
    targets = TargetsConfig(
        claude_desktop=target_choice in {"1", "2"},
        vscode_claude_code=target_choice in {"1", "3"},
        claude_cli=current.targets.claude_cli,
    )

    # Step 2: Proxy configuration with Happ/v2ray auto-detection
    default_client = current.proxy.client
    default_proto = current.proxy.protocol.value
    default_host = current.proxy.host
    default_port = current.proxy.port

    if env.best_proxy is not None:
        bp = env.best_proxy
        console.print(
            f"\n[green]Auto-detected proxy:[/green] {bp.client} -> "
            f"{bp.protocol.value}://{bp.host}:{bp.port} "
            f"(running={bp.process_running}, auth={bp.requires_auth})"
        )
        default_client = bp.client
        default_proto = bp.protocol.value
        default_host = bp.host
        default_port = bp.port
    else:
        console.print(
            "\n[yellow]No active Happ/v2ray proxy detected; using default 127.0.0.1:10809.[/yellow]"
        )

    proxy_host = Prompt.ask("Proxy IP / host", default=default_host)
    proxy_port = int(Prompt.ask("Proxy port", default=str(default_port)))
    proxy_proto = Prompt.ask(
        "Proxy protocol",
        choices=["http", "https", "socks5", "socks5h"],
        default=default_proto,
    )
    proxy_cfg = ProxyConfig(
        client=default_client,
        protocol=ProxyProtocol(proxy_proto),
        host=proxy_host,
        port=proxy_port,
    )

    # Step 3: Geo-Fencing policy
    bundle_str = ",".join(GEO_PRESET_BUNDLE)
    console.print("\nGeo-Fencing exit-region policy:")
    console.print("  - [bold]GB[/bold] (default, Europe/London)")
    console.print("  - [bold]ANY[/bold] (any country outside blocked_countries)")
    console.print(f"  - [bold]BUNDLE[/bold] ({bundle_str})")
    console.print("  - Single code (US, DE, NL, PL, SE, FI, FR, CH) or comma-separated ISO codes")
    while True:
        geo_raw = Prompt.ask("Allowed region policy", default=current.geo_fencing.policy)
        try:
            policy, allowed = parse_geo_policy_input(geo_raw)
            break
        except ConfigError as exc:
            console.print(f"[red]{exc}[/red]")

    geo_cfg = GeoFencingConfig(
        policy=policy,
        allowed_countries=allowed,
        blocked_countries=list(current.geo_fencing.blocked_countries),
        enforce_timezone=current.geo_fencing.enforce_timezone,
        enforce_locale=current.geo_fencing.enforce_locale,
    )

    # Step 4: Smart Claude Desktop dispatcher
    install_missing = False
    update_existing = False
    if targets.claude_desktop:
        cd = env.claude_desktop
        if cd.installed:
            ver = cd.version or "unknown"
            console.print(f"\n[green]Claude Desktop detected:[/green] version {ver}")
            update_existing = Confirm.ask(
                "Update Claude Desktop through proxy before applying protection?",
                default=False,
            )
        else:
            console.print("\n[yellow]Claude Desktop is not installed on this machine.[/yellow]")
            install_missing = Confirm.ask(
                "Automatically install Claude Desktop strictly through proxy now?",
                default=True,
            )

    new_cfg = ShieldConfig(
        enabled=True,
        targets=targets,
        proxy=proxy_cfg,
        geo_fencing=geo_cfg,
        watchdog=current.watchdog,
        installed_paths=current.installed_paths,
    )
    report = orchestrator.install_or_configure(
        new_cfg,
        install_missing_claude=install_missing,
        update_existing_claude=update_existing,
    )
    render_operation_report(console, report)


def _wizard_update(console: Console, orchestrator: ShieldOrchestrator) -> None:
    console.print("\n[bold cyan]=== 2. Safe Update / Install via Proxy ===[/bold cyan]")
    update_claude = Confirm.ask("Update/install Claude Desktop via proxy?", default=True)
    update_vscode = Confirm.ask("Update VS Code via proxy?", default=False)
    if not update_claude and not update_vscode:
        console.print("[yellow]Nothing selected.[/yellow]")
        return
    report = orchestrator.safe_update_apps(
        update_claude=update_claude,
        update_vscode=update_vscode,
    )
    render_operation_report(console, report)


def run_tui(orchestrator: ShieldOrchestrator, *, console: Console | None = None) -> int:
    """Run the interactive 5-item Rich TUI control panel."""
    con = console if console is not None else Console()
    con.print(
        Panel.fit(
            f"[bold cyan]{APP_DISPLAY_NAME} v{__version__}[/bold cyan]\n"
            "Zero-Trust Proxy Enforcer | Kernel Kill-Switch | 24/7 Watchdog",
            border_style="cyan",
        )
    )

    while True:
        con.print("\n[bold]Main Menu:[/bold]")
        con.print("  [1] Install / Change protection settings")
        con.print("  [2] Safely update or install apps via proxy")
        con.print("  [3] Diagnostics & Health Check")
        con.print("  [4] Pause / Resume firewall protection")
        con.print("  [5] Full uninstall & restore factory settings")
        con.print("  [0] Exit")

        choice = Prompt.ask("Select action", choices=["0", "1", "2", "3", "4", "5"], default="3")
        try:
            if choice == "0":
                return 0
            if choice == "1":
                _wizard_configure(con, orchestrator)
            elif choice == "2":
                _wizard_update(con, orchestrator)
            elif choice == "3":
                render_health_report(con, orchestrator.run_health_check())
            elif choice == "4":
                new_state = orchestrator.toggle_protection()
                label = "[green]RESUMED[/green]" if new_state else "[yellow]PAUSED[/yellow]"
                con.print(f"Firewall protection is now {label}.")
            elif choice == "5" and Confirm.ask(
                "Remove all firewall rules, services, and restore backups?"
            ):
                render_operation_report(con, orchestrator.uninstall())
        except Exception as exc:
            con.print(f"[bold red]Error:[/bold red] {exc}")
