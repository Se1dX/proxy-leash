"""Native Windows GUI built with CustomTkinter (RU/EN switcher + UAC button)."""

from __future__ import annotations

import contextlib
import ctypes
import importlib
import sys
import threading
from typing import TYPE_CHECKING, Any

from proxy_leash import __version__
from proxy_leash.constants import APP_DISPLAY_NAME, GEO_PRESET_BUNDLE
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
    from collections.abc import Callable

    from proxy_leash.core.orchestrator import ShieldOrchestrator


def _restart_elevated() -> bool:
    """Relaunch the current executable with UAC elevation via WinAPI ShellExecuteW."""
    if sys.platform != "win32":
        return False
    is_frozen = bool(getattr(sys, "frozen", False))
    exe = sys.executable
    params = "" if is_frozen else "-m proxy_leash --gui"
    try:
        res = int(ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1))
    except OSError:
        return False
    return res > 32


def run_windows_gui(orchestrator: ShieldOrchestrator) -> int:
    """Launch the native Windows CustomTkinter control window."""
    ctk: Any = importlib.import_module("customtkinter")
    tk: Any = importlib.import_module("tkinter")
    messagebox: Any = importlib.import_module("tkinter.messagebox")

    ctk.set_appearance_mode("System")
    ctk.set_default_color_theme("blue")

    cfg = orchestrator.config_manager.load_or_default()
    env = orchestrator.inspect_environment()
    is_admin = orchestrator.platform.system.is_elevated()
    state: dict[str, str] = {"lang": resolve_language(cfg.language)}

    app = ctk.CTk()
    app.title(f"{APP_DISPLAY_NAME} v{__version__}")
    app.geometry("860x690")
    app.minsize(780, 620)

    def _t(key: str, **kwargs: object) -> str:
        return tr(key, state["lang"], **kwargs)

    # --- Header Bar ---
    header = ctk.CTkFrame(app, corner_radius=10)
    header.pack(fill="x", padx=16, pady=(14, 8))

    title_col = ctk.CTkFrame(header, fg_color="transparent")
    title_col.pack(side="left", padx=14, pady=10)
    title_lbl = ctk.CTkLabel(
        title_col,
        text=f"{APP_DISPLAY_NAME} v{__version__}",
        font=ctk.CTkFont(size=20, weight="bold"),
        anchor="w",
    )
    title_lbl.pack(anchor="w")
    subtitle_lbl = ctk.CTkLabel(
        title_col,
        text=_t("app_subtitle"),
        font=ctk.CTkFont(size=12),
        text_color="gray",
        anchor="w",
    )
    subtitle_lbl.pack(anchor="w")

    right_col = ctk.CTkFrame(header, fg_color="transparent")
    right_col.pack(side="right", padx=14, pady=10)

    lang_seg = ctk.CTkSegmentedButton(right_col, values=["RU", "EN"], width=90)
    lang_seg.set(state["lang"].upper())
    lang_seg.pack(side="right", padx=(8, 0))

    admin_color = "#1f7a3e" if is_admin else "#a85c1b"
    admin_badge = ctk.CTkLabel(
        right_col,
        text=_t("badge_admin" if is_admin else "badge_standard_user"),
        fg_color=admin_color,
        text_color="white",
        corner_radius=6,
        padx=10,
        pady=4,
    )
    admin_badge.pack(side="right", padx=6)

    elevate_btn: Any = None
    if not is_admin:

        def _on_elevate() -> None:
            if _restart_elevated():
                app.destroy()

        elevate_btn = ctk.CTkButton(
            right_col,
            text=_t("btn_elevate"),
            width=145,
            fg_color="#c96a1b",
            hover_color="#9e5010",
            command=_on_elevate,
        )
        elevate_btn.pack(side="right", padx=6)

    # --- Targets Card ---
    targets_card = ctk.CTkFrame(app, corner_radius=10)
    targets_card.pack(fill="x", padx=16, pady=5)
    targets_title = ctk.CTkLabel(
        targets_card,
        text=_t("section_targets"),
        font=ctk.CTkFont(size=13, weight="bold"),
        anchor="w",
    )
    targets_title.pack(anchor="w", padx=14, pady=(10, 4))

    desktop_var = ctk.BooleanVar(value=cfg.targets.claude_desktop)
    vscode_var = ctk.BooleanVar(value=cfg.targets.vscode_claude_code)
    install_missing_var = ctk.BooleanVar(value=not env.claude_desktop.installed)

    row_targets = ctk.CTkFrame(targets_card, fg_color="transparent")
    row_targets.pack(fill="x", padx=14, pady=(2, 10))
    chk_desktop = ctk.CTkCheckBox(row_targets, text=_t("chk_claude_desktop"), variable=desktop_var)
    chk_desktop.pack(side="left", padx=(0, 18))
    chk_vscode = ctk.CTkCheckBox(row_targets, text=_t("chk_vscode_ext"), variable=vscode_var)
    chk_vscode.pack(side="left", padx=(0, 18))

    chk_auto_install = ctk.CTkCheckBox(
        targets_card,
        text=_t("chk_auto_install_claude"),
        variable=install_missing_var,
    )
    chk_auto_install.pack(anchor="w", padx=14, pady=(0, 10))

    # --- Proxy & Geo-Fencing Card ---
    net_card = ctk.CTkFrame(app, corner_radius=10)
    net_card.pack(fill="x", padx=16, pady=5)
    net_title = ctk.CTkLabel(
        net_card,
        text=_t("section_network"),
        font=ctk.CTkFont(size=13, weight="bold"),
        anchor="w",
    )
    net_title.pack(anchor="w", padx=14, pady=(10, 4))

    default_host = env.best_proxy.host if env.best_proxy else cfg.proxy.host
    default_port = env.best_proxy.port if env.best_proxy else cfg.proxy.port
    default_proto = env.best_proxy.protocol.value if env.best_proxy else cfg.proxy.protocol.value
    default_client = env.best_proxy.client if env.best_proxy else cfg.proxy.client

    row_net = ctk.CTkFrame(net_card, fg_color="transparent")
    row_net.pack(fill="x", padx=14, pady=(2, 12))
    proxy_lbl = ctk.CTkLabel(row_net, text=_t("label_proxy"))
    proxy_lbl.pack(side="left", padx=(0, 6))
    proto_var = ctk.StringVar(value=default_proto)
    ctk.CTkOptionMenu(
        row_net,
        values=["http", "https", "socks5", "socks5h"],
        variable=proto_var,
        width=95,
    ).pack(side="left", padx=(0, 6))
    host_entry = ctk.CTkEntry(row_net, width=145)
    host_entry.insert(0, default_host)
    host_entry.pack(side="left", padx=(0, 6))
    port_entry = ctk.CTkEntry(row_net, width=80)
    port_entry.insert(0, str(default_port))
    port_entry.pack(side="left", padx=(0, 16))

    region_lbl = ctk.CTkLabel(row_net, text=_t("label_region"))
    region_lbl.pack(side="left", padx=(0, 6))
    geo_presets = ["GB", "ANY", "BUNDLE", "US", "DE", "NL", "PL", "SE", "FI", "FR", "CH"]
    geo_combo = ctk.CTkComboBox(row_net, values=geo_presets, width=165)
    geo_combo.set(cfg.geo_fencing.policy)
    geo_combo.pack(side="left")

    # --- Diagnostics & Technical Log Panel ---
    log_card = ctk.CTkFrame(app, corner_radius=10)
    log_card.pack(fill="both", expand=True, padx=16, pady=6)

    log_header = ctk.CTkFrame(log_card, fg_color="transparent")
    log_header.pack(fill="x", padx=14, pady=(8, 2))
    log_title = ctk.CTkLabel(
        log_header,
        text=_t("section_logs"),
        font=ctk.CTkFont(size=13, weight="bold"),
    )
    log_title.pack(side="left")

    def _copy_all_log() -> None:
        content = log_box.get("1.0", "end-1c")
        app.clipboard_clear()
        app.clipboard_append(content)
        status_var.set(_t("log_copied"))

    btn_copy_log = ctk.CTkButton(
        log_header,
        text=_t("btn_copy_log"),
        width=120,
        height=26,
        command=_copy_all_log,
    )
    btn_copy_log.pack(side="right", padx=(8, 0))

    status_var = ctk.StringVar(value=_t("status_ready"))
    ctk.CTkLabel(log_header, textvariable=status_var, text_color="gray").pack(side="right")

    log_box = ctk.CTkTextbox(log_card, font=ctk.CTkFont(family="Consolas", size=12))
    log_box.pack(fill="both", expand=True, padx=12, pady=(4, 12))

    def _copy_selection() -> str:
        try:
            selected = log_box.get("sel.first", "sel.last")
        except Exception:
            selected = log_box.get("1.0", "end-1c")
        if selected:
            app.clipboard_clear()
            app.clipboard_append(selected)
            status_var.set(_t("log_copied"))
        return "break"

    def _select_all_log() -> str:
        log_box.tag_add("sel", "1.0", "end-1c")
        return "break"

    def _on_log_ctrl_key(event: Any) -> str | None:
        # Handle physical keycodes so Ctrl+C (67) and Ctrl+A (65) work on RU & EN layouts
        if event.keycode == 67:
            return _copy_selection()
        if event.keycode == 65:
            return _select_all_log()
        return None

    def _show_log_context_menu(event: Any) -> None:
        menu = tk.Menu(app, tearoff=0)
        menu.add_command(label=_t("menu_copy"), command=_copy_selection)
        menu.add_command(label=_t("menu_select_all"), command=_select_all_log)
        menu.tk_popup(event.x_root, event.y_root)

    log_box._textbox.bind("<Control-KeyPress>", _on_log_ctrl_key)
    log_box._textbox.bind("<Button-3>", _show_log_context_menu)

    def _append_log(text: str) -> None:
        log_box.insert("end", text + "\n")
        log_box.see("end")

    def _finish_async(message: str, status_key: str) -> None:
        _append_log(message)
        status_var.set(_t(status_key))

    def _run_async(op_key: str, task: Callable[[], str]) -> None:
        status_var.set(f"{_t(op_key)}...")

        def _worker() -> None:
            try:
                output = task()
                app.after(0, _finish_async, output, "status_done")
            except Exception as exc:
                app.after(0, _finish_async, f"[ERROR] {exc}", "status_error")

        threading.Thread(target=_worker, daemon=True).start()

    def _require_admin_or_prompt() -> bool:
        if is_admin:
            return True
        if messagebox.askyesno(APP_DISPLAY_NAME, _t("prompt_elevate_msg")) and _restart_elevated():
            app.destroy()
        return False

    def _on_install() -> None:
        if not _require_admin_or_prompt():
            return

        def _task() -> str:
            policy, allowed = parse_geo_policy_input(geo_combo.get())
            new_cfg = ShieldConfig(
                enabled=True,
                language=state["lang"],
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

        _run_async("op_applying", _task)

    def _on_update() -> None:
        if not _require_admin_or_prompt():
            return

        def _task() -> str:
            rep = orchestrator.safe_update_apps(update_claude=True, update_vscode=False)
            lines = [f"=== {rep.summary} ==="]
            lines.extend(
                f"  [{'PASS' if c.passed else 'FAIL'}] {c.name}: {c.detail}" for c in rep.checks
            )
            return "\n".join(lines)

        _run_async("op_updating", _task)

    def _on_health() -> None:
        def _task() -> str:
            health = orchestrator.run_health_check()
            state_lbl = _t("state_protected" if health.overall_ok else "state_attention")
            lines = [
                f"=== {state_lbl} ===",
                f"Firewall active: {health.firewall_active} | Proxy up: {health.proxy_reachable}",
            ]
            lines.extend(
                f"  [{'PASS' if c.passed else 'FAIL'}] {c.name}: {c.detail}" for c in health.checks
            )
            lines.append(f"Protected executables ({len(health.protected_executables)}):")
            lines.extend(f"  - {exe}" for exe in health.protected_executables)
            return "\n".join(lines)

        _run_async("op_health", _task)

    def _on_toggle() -> None:
        if not _require_admin_or_prompt():
            return

        def _task() -> str:
            active = orchestrator.toggle_protection()
            label = _t("state_resumed" if active else "state_paused")
            return _t("tui_fw_now", state=label)

        _run_async("op_toggle", _task)

    def _on_uninstall() -> None:
        if not _require_admin_or_prompt():
            return
        confirmed = messagebox.askyesno(
            _t("confirm_uninstall_title"),
            _t("confirm_uninstall_msg"),
        )
        if not confirmed:
            return

        def _task() -> str:
            rep = orchestrator.uninstall()
            return rep.summary

        _run_async("op_uninstall", _task)

    # --- Action Buttons (5 primary items) ---
    btn_frame = ctk.CTkFrame(app, corner_radius=10)
    btn_frame.pack(fill="x", padx=16, pady=(4, 14))
    btn_install = ctk.CTkButton(btn_frame, text=_t("btn_install"), command=_on_install)
    btn_install.pack(side="left", padx=6, pady=10, expand=True, fill="x")
    btn_update = ctk.CTkButton(btn_frame, text=_t("btn_update"), command=_on_update)
    btn_update.pack(side="left", padx=6, pady=10, expand=True, fill="x")
    btn_health = ctk.CTkButton(btn_frame, text=_t("btn_health"), command=_on_health)
    btn_health.pack(side="left", padx=6, pady=10, expand=True, fill="x")
    btn_toggle = ctk.CTkButton(btn_frame, text=_t("btn_toggle"), command=_on_toggle)
    btn_toggle.pack(side="left", padx=6, pady=10, expand=True, fill="x")
    btn_uninstall = ctk.CTkButton(
        btn_frame,
        text=_t("btn_uninstall"),
        fg_color="#a83232",
        hover_color="#802424",
        command=_on_uninstall,
    )
    btn_uninstall.pack(side="left", padx=6, pady=10, expand=True, fill="x")

    def _apply_language(selected: str) -> None:
        state["lang"] = selected.lower()
        subtitle_lbl.configure(text=_t("app_subtitle"))
        admin_badge.configure(text=_t("badge_admin" if is_admin else "badge_standard_user"))
        if elevate_btn is not None:
            elevate_btn.configure(text=_t("btn_elevate"))
        targets_title.configure(text=_t("section_targets"))
        chk_desktop.configure(text=_t("chk_claude_desktop"))
        chk_vscode.configure(text=_t("chk_vscode_ext"))
        chk_auto_install.configure(text=_t("chk_auto_install_claude"))
        net_title.configure(text=_t("section_network"))
        proxy_lbl.configure(text=_t("label_proxy"))
        region_lbl.configure(text=_t("label_region"))
        log_title.configure(text=_t("section_logs"))
        btn_copy_log.configure(text=_t("btn_copy_log"))
        btn_install.configure(text=_t("btn_install"))
        btn_update.configure(text=_t("btn_update"))
        btn_health.configure(text=_t("btn_health"))
        btn_toggle.configure(text=_t("btn_toggle"))
        btn_uninstall.configure(text=_t("btn_uninstall"))
        status_var.set(_t("status_ready"))
        if orchestrator.config_manager.exists():
            with contextlib.suppress(Exception):
                loaded = orchestrator.config_manager.load()
                loaded.language = state["lang"]
                orchestrator.config_manager.save(loaded)

    lang_seg.configure(command=_apply_language)

    # Initial startup diagnostics summary inside log window
    if not is_admin:
        _append_log(f"[WARN] {_t('warn_need_admin')}")
    claude_status = (
        f"v{env.claude_desktop.version or 'installed'}"
        if env.claude_desktop.installed
        else _t("log_not_installed")
    )
    _append_log(_t("log_detected_claude", status=claude_status))
    if env.best_proxy:
        url = f"{env.best_proxy.protocol.value}://{env.best_proxy.host}:{env.best_proxy.port}"
        _append_log(_t("log_detected_proxy", client=env.best_proxy.client, url=url))
    else:
        _append_log(_t("log_no_proxy"))
    _append_log(_t("log_bundle_hint", bundle=",".join(GEO_PRESET_BUNDLE)))

    app.mainloop()
    return 0
