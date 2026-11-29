"""Unified CLI argument parser and command dispatcher."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from rich.console import Console

from proxy_leash import __version__
from proxy_leash.constants import APP_DISPLAY_NAME, APP_NAME
from proxy_leash.core.config import ConfigError, ConfigManager
from proxy_leash.core.geoip import parse_geo_policy_input
from proxy_leash.core.logging_setup import configure_logging
from proxy_leash.core.models import (
    GeoFencingConfig,
    ProxyConfig,
    ProxyProtocol,
    ShieldConfig,
    TargetsConfig,
)
from proxy_leash.core.orchestrator import ShieldOrchestrator
from proxy_leash.core.watchdog import ProxyWatchdog
from proxy_leash.platforms.factory import create_platform_bundle
from proxy_leash.ui.gui_windows import run_windows_gui
from proxy_leash.ui.tray import run_watchdog_with_tray
from proxy_leash.ui.tui_linux import render_health_report, render_operation_report, run_tui

if TYPE_CHECKING:
    from proxy_leash.core.interfaces import PlatformBundle


def build_parser() -> argparse.ArgumentParser:
    """Build the unified CLI parser supporting user flags and hidden internal modes."""
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description=(
            f"{APP_DISPLAY_NAME}: Zero-Trust proxy enforcer, kernel kill-switch, and 24/7 watchdog."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    parser.add_argument("--config", type=Path, default=None, help="Custom path to config.json")
    parser.add_argument("--tui", action="store_true", help="Force interactive terminal UI")
    parser.add_argument("--gui", action="store_true", help="Force Windows GUI mode")

    # Primary 5 CLI actions
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--install",
        action="store_true",
        help="Install or apply Zero-Trust protection settings",
    )
    actions.add_argument(
        "--update",
        action="store_true",
        help="Safely update or install target apps strictly through proxy",
    )
    actions.add_argument(
        "--status",
        "--doctor",
        dest="status",
        action="store_true",
        help="Run diagnostics, firewall leak test, and Geo-IP health check",
    )
    actions.add_argument(
        "--toggle",
        action="store_true",
        help="Temporarily pause or resume firewall protection",
    )
    actions.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove firewall rules, services, and restore factory backups",
    )

    # Hidden internal entrypoints invoked by launchers, systemd, and Task Scheduler
    actions.add_argument("--internal-watchdog", action="store_true", help=argparse.SUPPRESS)
    actions.add_argument("--internal-apply-firewall", action="store_true", help=argparse.SUPPRESS)
    actions.add_argument("--internal-heal", action="store_true", help=argparse.SUPPRESS)
    actions.add_argument(
        "--internal-launch-desktop",
        nargs=argparse.REMAINDER,
        default=None,
        help=argparse.SUPPRESS,
    )

    # Optional non-interactive configuration flags for --install / --update
    parser.add_argument(
        "--targets",
        type=str,
        default=None,
        help="Comma-separated targets: desktop,vscode,cli (for --install)",
    )
    parser.add_argument(
        "--proxy",
        type=str,
        default=None,
        help="Proxy URL e.g. http://127.0.0.1:10809 (for --install)",
    )
    parser.add_argument(
        "--geo",
        type=str,
        default=None,
        help="Geo-Fencing policy: GB, ANY, BUNDLE, or CSV codes (for --install)",
    )
    parser.add_argument(
        "--install-claude",
        action="store_true",
        help="Auto-install missing Claude Desktop via proxy during --install",
    )
    parser.add_argument(
        "--update-claude",
        action="store_true",
        help="Update Claude Desktop via proxy during --install / --update",
    )
    parser.add_argument(
        "--update-vscode",
        action="store_true",
        help="Update VS Code via proxy during --update",
    )
    return parser


def _parse_proxy_arg(raw: str, current: ProxyConfig) -> ProxyConfig:
    parsed = urlparse(raw.strip())
    if not parsed.scheme or not parsed.hostname or parsed.port is None:
        raise ConfigError(f"Invalid --proxy URL {raw!r}; expected format http://127.0.0.1:10809")
    return ProxyConfig(
        client=current.client,
        protocol=ProxyProtocol(parsed.scheme.lower()),
        host=parsed.hostname,
        port=parsed.port,
    )


def _apply_cli_overrides(args: argparse.Namespace, current: ShieldConfig) -> ShieldConfig:
    targets = TargetsConfig(
        claude_desktop=current.targets.claude_desktop,
        vscode_claude_code=current.targets.vscode_claude_code,
        claude_cli=current.targets.claude_cli,
    )
    if args.targets is not None:
        tokens = {part.strip().lower() for part in args.targets.split(",") if part.strip()}
        targets = TargetsConfig(
            claude_desktop="desktop" in tokens,
            vscode_claude_code="vscode" in tokens,
            claude_cli="cli" in tokens,
        )

    proxy = _parse_proxy_arg(args.proxy, current.proxy) if args.proxy else current.proxy

    geo = current.geo_fencing
    if args.geo:
        policy, allowed = parse_geo_policy_input(args.geo)
        geo = GeoFencingConfig(
            policy=policy,
            allowed_countries=allowed,
            blocked_countries=list(current.geo_fencing.blocked_countries),
            enforce_timezone=current.geo_fencing.enforce_timezone,
            enforce_locale=current.geo_fencing.enforce_locale,
        )

    return ShieldConfig(
        enabled=True,
        targets=targets,
        proxy=proxy,
        geo_fencing=geo,
        watchdog=current.watchdog,
        installed_paths=current.installed_paths,
    )


def run_cli(
    argv: list[str] | None = None,
    *,
    platform_bundle: PlatformBundle | None = None,
    console: Console | None = None,
) -> int:
    """Parse arguments and execute the selected Proxy Leash workflow."""
    parser = build_parser()
    args = parser.parse_args(argv)

    is_internal = bool(
        args.internal_watchdog
        or args.internal_apply_firewall
        or args.internal_heal
        or args.internal_launch_desktop is not None
    )
    configure_logging(
        level=logging.INFO,
        ipc_silent=is_internal,
        console=False,
    )

    bundle = platform_bundle if platform_bundle is not None else create_platform_bundle()
    config_manager = ConfigManager(args.config)
    orchestrator = ShieldOrchestrator(bundle, config_manager)
    con = console if console is not None else Console()

    # Hidden internal modes
    if args.internal_watchdog:
        watchdog = ProxyWatchdog(config_manager, bundle.notifier, bundle.system)
        return run_watchdog_with_tray(watchdog, bundle.system)

    if args.internal_apply_firewall:
        orchestrator.apply_firewall_from_config()
        return 0

    if args.internal_heal:
        orchestrator.heal_from_config()
        return 0

    if args.internal_launch_desktop is not None:
        return orchestrator.launch_claude_desktop_protected(args.internal_launch_desktop)

    # Public CLI actions
    if args.install:
        cfg = _apply_cli_overrides(args, config_manager.load_or_default())
        report = orchestrator.install_or_configure(
            cfg,
            install_missing_claude=bool(args.install_claude),
            update_existing_claude=bool(args.update_claude),
        )
        render_operation_report(con, report)
        return 0 if report.success else 1

    if args.update:
        update_claude = bool(args.update_claude) or not bool(args.update_vscode)
        report = orchestrator.safe_update_apps(
            update_claude=update_claude,
            update_vscode=bool(args.update_vscode),
        )
        render_operation_report(con, report)
        return 0 if report.success else 1

    if args.status:
        health = orchestrator.run_health_check()
        render_health_report(con, health)
        return 0 if health.overall_ok else 1

    if args.toggle:
        active = orchestrator.toggle_protection()
        con.print(
            f"{APP_DISPLAY_NAME}: firewall protection is now {'RESUMED' if active else 'PAUSED'}."
        )
        return 0

    if args.uninstall:
        report = orchestrator.uninstall()
        render_operation_report(con, report)
        return 0 if report.success else 1

    # Interactive mode (no action flag): Windows defaults to native GUI, Linux to Rich TUI
    if args.gui or (sys.platform == "win32" and not args.tui):
        try:
            return run_windows_gui(orchestrator)
        except Exception:
            return run_tui(orchestrator, console=con)

    return run_tui(orchestrator, console=con)
