"""Interactive Rich TUI wizard (5-item control panel) with RU/EN support."""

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
from proxy_leash.core.i18n import resolve_language, tr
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


def render_health_report(
    console: Console,
    health: HealthReport,
    *,
    lang: str | None = None,
) -> None:
    """Display a comprehensive Health Check report."""
    active_lang = resolve_language(lang if lang is not None else health.config.language)
    if not health.config.enabled:
        status_str = f"[bold yellow]{tr('state_paused', active_lang)}[/bold yellow]"
    elif health.overall_ok:
        status_str = f"[bold green]{tr('state_protected', active_lang)}[/bold green]"
    else:
        status_str = f"[bold red]{tr('state_attention', active_lang)}[/bold red]"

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


def _wizard_configure(console: Console, orchestrator: ShieldOrchestrator, lang: str) -> None:
    console.print(f"\n[bold cyan]{tr('tui_step1_title', lang)}[/bold cyan]")
    env = orchestrator.inspect_environment()
    current = orchestrator.config_manager.load_or_default()

    console.print(f"\n{tr('tui_select_targets', lang)}")
    console.print(tr("tui_target_1", lang))
    console.print(tr("tui_target_2", lang))
    console.print(tr("tui_target_3", lang))
    target_choice = Prompt.ask(
        tr("tui_prompt_target", lang),
        choices=["1", "2", "3"],
        default="1",
    )
    targets = TargetsConfig(
        claude_desktop=target_choice in {"1", "2"},
        vscode_claude_code=target_choice in {"1", "3"},
        claude_cli=current.targets.claude_cli,
    )

    default_client = current.proxy.client
    default_proto = current.proxy.protocol.value
    default_host = current.proxy.host
    default_port = current.proxy.port

    if env.best_proxy is not None:
        bp = env.best_proxy
        url = f"{bp.protocol.value}://{bp.host}:{bp.port}"
        console.print(
            f"\n[green]{tr('log_detected_proxy', lang, client=bp.client, url=url)}[/green]"
        )
        default_client = bp.client
        default_proto = bp.protocol.value
        default_host = bp.host
        default_port = bp.port
    else:
        console.print(f"\n[yellow]{tr('log_no_proxy', lang)}[/yellow]")

    proxy_host = Prompt.ask(tr("tui_prompt_host", lang), default=default_host)
    proxy_port = int(Prompt.ask(tr("tui_prompt_port", lang), default=str(default_port)))
    proxy_proto = Prompt.ask(
        tr("tui_prompt_proto", lang),
        choices=["http", "https", "socks5", "socks5h"],
        default=default_proto,
    )
    proxy_cfg = ProxyConfig(
        client=default_client,
        protocol=ProxyProtocol(proxy_proto),
        host=proxy_host,
        port=proxy_port,
    )

    bundle_str = ",".join(GEO_PRESET_BUNDLE)
    console.print(f"\n{tr('log_bundle_hint', lang, bundle=bundle_str)}")
    console.print("  GB | ANY | BUNDLE | US,DE,NL,PL,SE,FI,FR,CH")
    while True:
        geo_raw = Prompt.ask(tr("tui_prompt_geo", lang), default=current.geo_fencing.policy)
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

    install_missing = False
    update_existing = False
    if targets.claude_desktop:
        cd = env.claude_desktop
        if cd.installed:
            status = f"v{cd.version or 'installed'}"
            console.print(f"\n[green]{tr('log_detected_claude', lang, status=status)}[/green]")
            update_existing = Confirm.ask(tr("tui_prompt_update_existing", lang), default=False)
        else:
            status = tr("log_not_installed", lang)
            console.print(f"\n[yellow]{tr('log_detected_claude', lang, status=status)}[/yellow]")
            install_missing = Confirm.ask(tr("tui_prompt_install_missing", lang), default=True)

    new_cfg = ShieldConfig(
        enabled=True,
        language=lang,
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


def _wizard_update(console: Console, orchestrator: ShieldOrchestrator, lang: str) -> None:
    console.print(f"\n[bold cyan]{tr('tui_step2_title', lang)}[/bold cyan]")
    update_claude = Confirm.ask(tr("tui_prompt_update_claude", lang), default=True)
    update_vscode = Confirm.ask(tr("tui_prompt_update_vscode", lang), default=False)
    if not update_claude and not update_vscode:
        console.print(f"[yellow]{tr('tui_nothing_selected', lang)}[/yellow]")
        return
    report = orchestrator.safe_update_apps(
        update_claude=update_claude,
        update_vscode=update_vscode,
    )
    render_operation_report(console, report)


def run_tui(orchestrator: ShieldOrchestrator, *, console: Console | None = None) -> int:
    """Run the interactive bilingual Rich TUI control panel."""
    con = console if console is not None else Console()
    cfg = orchestrator.config_manager.load_or_default()
    lang = resolve_language(cfg.language)

    while True:
        con.print(
            Panel.fit(
                f"[bold cyan]{APP_DISPLAY_NAME} v{__version__}[/bold cyan]\n"
                f"{tr('app_subtitle', lang)}",
                border_style="cyan",
            )
        )
        con.print(f"\n[bold]{tr('tui_menu_title', lang)}[/bold]")
        con.print(tr("tui_opt_1", lang))
        con.print(tr("tui_opt_2", lang))
        con.print(tr("tui_opt_3", lang))
        con.print(tr("tui_opt_4", lang))
        con.print(tr("tui_opt_5", lang))
        con.print(tr("tui_opt_lang", lang))
        con.print(tr("tui_opt_0", lang))

        choice = Prompt.ask(
            tr("tui_select_action", lang),
            choices=["0", "1", "2", "3", "4", "5", "l", "L"],
            default="3",
        ).lower()

        try:
            if choice == "0":
                return 0
            if choice == "l":
                lang = "en" if lang == "ru" else "ru"
                if orchestrator.config_manager.exists():
                    loaded = orchestrator.config_manager.load()
                    loaded.language = lang
                    orchestrator.config_manager.save(loaded)
                con.print(f"[cyan]{tr('tui_lang_switched', lang, lang=lang.upper())}[/cyan]")
            elif choice == "1":
                _wizard_configure(con, orchestrator, lang)
            elif choice == "2":
                _wizard_update(con, orchestrator, lang)
            elif choice == "3":
                render_health_report(con, orchestrator.run_health_check(), lang=lang)
            elif choice == "4":
                new_state = orchestrator.toggle_protection()
                key = "state_resumed" if new_state else "state_paused"
                color = "green" if new_state else "yellow"
                state_badge = f"[{color}]{tr(key, lang)}[/{color}]"
                con.print(tr("tui_fw_now", lang, state=state_badge))
            elif choice == "5" and Confirm.ask(tr("confirm_uninstall_msg", lang)):
                render_operation_report(con, orchestrator.uninstall())
        except Exception as exc:
            con.print(f"[bold red]Error:[/bold red] {exc}")
