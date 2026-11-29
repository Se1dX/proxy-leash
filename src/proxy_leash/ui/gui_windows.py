"""Native Windows GUI built with CustomTkinter (lazy-imported for cross-platform safety)."""

from __future__ import annotations

import importlib
import threading
from typing import TYPE_CHECKING, Any

from proxy_leash import __version__
from proxy_leash.constants import APP_DISPLAY_NAME, GEO_PRESET_BUNDLE
from proxy_leash.core.geoip import parse_geo_policy_input
from proxy_leash.core.models import (
    GeoFencingConfig,
    ProxyConfig,
    ProxyProtocol,
    ShieldConfig,
    TargetsConfig,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from proxy_leash.core.orchestrator import ShieldOrchestrator


def run_windows_gui(orchestrator: ShieldOrchestrator) -> int:
    """Launch the native Windows CustomTkinter control window."""
    ctk: Any = importlib.import_module("customtkinter")
    messagebox: Any = importlib.import_module("tkinter.messagebox")

    ctk.set_appearance_mode("System")
    ctk.set_default_color_theme("blue")

    app = ctk.CTk()
    app.title(f"{APP_DISPLAY_NAME} v{__version__}")
    app.geometry("760x640")
    app.minsize(700, 580)

    cfg = orchestrator.config_manager.load_or_default()
    env = orchestrator.inspect_environment()

    # Header
    header = ctk.CTkFrame(app)
    header.pack(fill="x", padx=16, pady=(14, 8))
    ctk.CTkLabel(
        header,
        text=f"{APP_DISPLAY_NAME} v{__version__} — Zero-Trust Proxy Enforcer",
        font=ctk.CTkFont(size=18, weight="bold"),
    ).pack(side="left", padx=12, pady=10)

    status_var = ctk.StringVar(value="Ready")
    ctk.CTkLabel(header, textvariable=status_var).pack(side="right", padx=12)

    # Configuration Card
    cfg_frame = ctk.CTkFrame(app)
    cfg_frame.pack(fill="x", padx=16, pady=6)

    desktop_var = ctk.BooleanVar(value=cfg.targets.claude_desktop)
    vscode_var = ctk.BooleanVar(value=cfg.targets.vscode_claude_code)
    install_missing_var = ctk.BooleanVar(value=not env.claude_desktop.installed)

    row_targets = ctk.CTkFrame(cfg_frame, fg_color="transparent")
    row_targets.pack(fill="x", padx=12, pady=(10, 4))
    ctk.CTkCheckBox(row_targets, text="Claude Desktop", variable=desktop_var).pack(
        side="left", padx=(0, 16)
    )
    ctk.CTkCheckBox(
        row_targets,
        text="VS Code Claude Code (surgical)",
        variable=vscode_var,
    ).pack(side="left", padx=(0, 16))
    ctk.CTkCheckBox(
        row_targets,
        text="Auto-install missing Claude via proxy",
        variable=install_missing_var,
    ).pack(side="left")

    # Proxy Row
    default_host = env.best_proxy.host if env.best_proxy else cfg.proxy.host
    default_port = env.best_proxy.port if env.best_proxy else cfg.proxy.port
    default_proto = env.best_proxy.protocol.value if env.best_proxy else cfg.proxy.protocol.value
    default_client = env.best_proxy.client if env.best_proxy else cfg.proxy.client

    row_proxy = ctk.CTkFrame(cfg_frame, fg_color="transparent")
    row_proxy.pack(fill="x", padx=12, pady=4)
    ctk.CTkLabel(row_proxy, text="Proxy:").pack(side="left", padx=(0, 6))
    proto_var = ctk.StringVar(value=default_proto)
    ctk.CTkOptionMenu(
        row_proxy,
        values=["http", "https", "socks5", "socks5h"],
        variable=proto_var,
        width=95,
    ).pack(side="left", padx=(0, 6))
    host_entry = ctk.CTkEntry(row_proxy, width=140)
    host_entry.insert(0, default_host)
    host_entry.pack(side="left", padx=(0, 6))
    port_entry = ctk.CTkEntry(row_proxy, width=80)
    port_entry.insert(0, str(default_port))
    port_entry.pack(side="left", padx=(0, 12))

    # Geo-Fencing selector
    ctk.CTkLabel(row_proxy, text="Region:").pack(side="left", padx=(0, 6))
    geo_presets = ["GB", "ANY", "BUNDLE", "US", "DE", "NL", "PL", "SE", "FI", "FR", "CH"]
    geo_combo = ctk.CTkComboBox(row_proxy, values=geo_presets, width=150)
    geo_combo.set(cfg.geo_fencing.policy)
    geo_combo.pack(side="left")

    # Output Console
    log_box = ctk.CTkTextbox(app, height=260, font=ctk.CTkFont(family="Consolas", size=12))
    log_box.pack(fill="both", expand=True, padx=16, pady=8)

    def _append_log(text: str) -> None:
        log_box.insert("end", text + "\n")
        log_box.see("end")

    def _finish_async(message: str, status: str) -> None:
        _append_log(message)
        status_var.set(status)

    def _run_async(label: str, task: Callable[[], str]) -> None:
        status_var.set(f"{label}...")

        def _worker() -> None:
            try:
                output = task()
                app.after(0, _finish_async, output, "Done")
            except Exception as exc:
                app.after(0, _finish_async, f"[ERROR] {exc}", "Error")

        threading.Thread(target=_worker, daemon=True).start()

    def _on_install() -> None:
        def _task() -> str:
            policy, allowed = parse_geo_policy_input(geo_combo.get())
            new_cfg = ShieldConfig(
                enabled=True,
                targets=TargetsConfig(
                    claude_desktop=bool(desktop_var.get()),
                    vscode_claude_code=bool(vscode_var.get()),
                    claude_cli=cfg.targets.claude_cli,
                ),
                proxy=ProxyConfig(
                    client=default_client,
                    protocol=ProxyProtocol(proto_var.get()),
                    host=host_entry.get().strip(),
                    port=int(port_entry.get().strip()),
                ),
                geo_fencing=GeoFencingConfig(
                    policy=policy,
                    allowed_countries=allowed,
                    blocked_countries=list(cfg.geo_fencing.blocked_countries),
                    enforce_timezone=cfg.geo_fencing.enforce_timezone,
                    enforce_locale=cfg.geo_fencing.enforce_locale,
                ),
                watchdog=cfg.watchdog,
            )
            rep = orchestrator.install_or_configure(
                new_cfg,
                install_missing_claude=bool(install_missing_var.get()),
            )
            lines = [f"=== {rep.summary} ==="]
            lines.extend(
                f"  [{'PASS' if c.passed else 'FAIL'}] {c.name}: {c.detail}" for c in rep.checks
            )
            lines.extend(f"  [WARN] {w}" for w in rep.warnings)
            return "\n".join(lines)

        _run_async("Applying protection", _task)

    def _on_update() -> None:
        def _task() -> str:
            rep = orchestrator.safe_update_apps(update_claude=True, update_vscode=False)
            lines = [f"=== {rep.summary} ==="]
            lines.extend(
                f"  [{'PASS' if c.passed else 'FAIL'}] {c.name}: {c.detail}" for c in rep.checks
            )
            return "\n".join(lines)

        _run_async("Updating via proxy", _task)

    def _on_health() -> None:
        def _task() -> str:
            health = orchestrator.run_health_check()
            lines = [
                f"=== Health Check: {'OK' if health.overall_ok else 'ATTENTION'} ===",
                f"Firewall active: {health.firewall_active} | Proxy up: {health.proxy_reachable}",
            ]
            lines.extend(
                f"  [{'PASS' if c.passed else 'FAIL'}] {c.name}: {c.detail}" for c in health.checks
            )
            lines.append(f"Protected executables: {len(health.protected_executables)}")
            return "\n".join(lines)

        _run_async("Running diagnostics", _task)

    def _on_toggle() -> None:
        def _task() -> str:
            active = orchestrator.toggle_protection()
            return f"Firewall protection is now {'RESUMED' if active else 'PAUSED'}."

        _run_async("Toggling firewall", _task)

    def _on_uninstall() -> None:
        confirmed = messagebox.askyesno(
            APP_DISPLAY_NAME,
            "Remove all firewall rules, services, and restore original backups?",
        )
        if not confirmed:
            return

        def _task() -> str:
            rep = orchestrator.uninstall()
            return rep.summary

        _run_async("Uninstalling", _task)

    # Action Buttons (5 primary items)
    btn_frame = ctk.CTkFrame(app)
    btn_frame.pack(fill="x", padx=16, pady=(4, 14))
    ctk.CTkButton(btn_frame, text="1. Install / Apply", command=_on_install).pack(
        side="left", padx=6, pady=10, expand=True, fill="x"
    )
    ctk.CTkButton(btn_frame, text="2. Safe Update", command=_on_update).pack(
        side="left", padx=6, pady=10, expand=True, fill="x"
    )
    ctk.CTkButton(btn_frame, text="3. Health Check", command=_on_health).pack(
        side="left", padx=6, pady=10, expand=True, fill="x"
    )
    ctk.CTkButton(btn_frame, text="4. Pause / Resume", command=_on_toggle).pack(
        side="left", padx=6, pady=10, expand=True, fill="x"
    )
    ctk.CTkButton(
        btn_frame,
        text="5. Uninstall",
        fg_color="#a83232",
        hover_color="#802424",
        command=_on_uninstall,
    ).pack(side="left", padx=6, pady=10, expand=True, fill="x")

    claude_status = (
        f"v{env.claude_desktop.version or 'installed'}"
        if env.claude_desktop.installed
        else "Not installed"
    )
    _append_log(f"Detected Claude Desktop: {claude_status}")
    _append_log(f"Geo preset BUNDLE = {','.join(GEO_PRESET_BUNDLE)}")
    if env.best_proxy:
        _append_log(
            f"Auto-detected proxy: {env.best_proxy.client} "
            f"({env.best_proxy.protocol.value}://{env.best_proxy.host}:{env.best_proxy.port})"
        )

    app.mainloop()
    return 0
