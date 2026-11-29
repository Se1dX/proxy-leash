"""System tray status icon and quick-control menu for the 24/7 Watchdog."""

from __future__ import annotations

import contextlib
import importlib
import logging
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any

from proxy_leash.constants import APP_DISPLAY_NAME
from proxy_leash.core.i18n import tr

if TYPE_CHECKING:
    from pathlib import Path

    from proxy_leash.core.interfaces import SystemContext
    from proxy_leash.core.watchdog import ProxyWatchdog

logger = logging.getLogger("proxy_leash.tray")

STATE_COLORS: dict[str, tuple[int, int, int, int]] = {
    "green": (34, 168, 83, 255),
    "yellow": (224, 168, 22, 255),
    "red": (214, 52, 52, 255),
}


def _create_shield_icon(color_name: str) -> Any:
    """Draw a crisp 64x64 shield badge icon using Pillow."""
    image_mod: Any = importlib.import_module("PIL.Image")
    draw_mod: Any = importlib.import_module("PIL.ImageDraw")

    size = 64
    img = image_mod.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = draw_mod.Draw(img)
    fill = STATE_COLORS.get(color_name, STATE_COLORS["green"])

    shield_poly = [(32, 4), (56, 14), (52, 38), (32, 60), (12, 38), (8, 14)]
    draw.polygon(shield_poly, fill=fill, outline=(255, 255, 255, 230))
    draw.line([(22, 32), (29, 40), (43, 22)], fill=(255, 255, 255, 255), width=5)
    return img


def _spawn_self(binary: Path, *args: str) -> None:
    cmd = (
        [str(binary), *args]
        if getattr(sys, "frozen", False)
        else [sys.executable, "-m", "proxy_leash", *args]
    )
    flags = (
        getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if sys.platform == "win32"
        else 0
    )
    with contextlib.suppress(OSError):
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
            start_new_session=(sys.platform != "win32"),
            close_fds=True,
        )


def run_watchdog_with_tray(watchdog: ProxyWatchdog, system: SystemContext) -> int:
    """Run the 24/7 Watchdog alongside a lightweight system tray indicator."""
    if not system.acquire_single_instance_lock("proxy-leash-watchdog"):
        logger.info("Watchdog instance is already running; exiting cleanly")
        return 0

    try:
        pystray: Any = importlib.import_module("pystray")
    except Exception:
        # Headless fallback when no tray backend is available
        system.release_single_instance_lock()
        return watchdog.run_forever()

    binary = system.get_binary_install_path()
    if not binary.exists():
        binary = importlib.import_module("pathlib").Path(sys.executable)

    icon_holder: dict[str, Any] = {"icon": None}

    def _status_text(_item: Any) -> str:
        color, country, lang = watchdog.tray_state
        if color == "yellow":
            return tr("tray_status_paused", lang)
        if color == "red":
            return tr("tray_status_down", lang)
        return tr("tray_status_ok", lang, country=country or "?")

    def _label(key: str) -> str:
        _, _, lang = watchdog.tray_state
        return tr(key, lang)

    def _on_open_gui(_icon: Any, _item: Any) -> None:
        _spawn_self(binary, "--gui" if sys.platform == "win32" else "--tui")

    def _on_launch_claude(_icon: Any, _item: Any) -> None:
        _spawn_self(binary, "--internal-launch-desktop")

    def _on_exit(icon: Any, _item: Any) -> None:
        watchdog.stop()
        icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem(_status_text, lambda _i, _it: None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(lambda _i: _label("tray_open_gui"), _on_open_gui, default=True),
        pystray.MenuItem(lambda _i: _label("tray_launch_claude"), _on_launch_claude),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(lambda _i: _label("tray_exit"), _on_exit),
    )

    color, _, _ = watchdog.tray_state
    try:
        icon = pystray.Icon(
            "proxy-leash",
            _create_shield_icon(color),
            APP_DISPLAY_NAME,
            menu,
        )
        icon_holder["icon"] = icon
    except Exception:
        system.release_single_instance_lock()
        return watchdog.run_forever()

    def _watchdog_worker() -> None:
        last_color = color
        try:
            while not watchdog._stop_event.is_set():
                try:
                    watchdog.tick()
                except Exception:
                    logger.exception("Unhandled error inside Watchdog tick")
                new_color, country, _ = watchdog.tray_state
                if new_color != last_color and icon_holder["icon"] is not None:
                    last_color = new_color
                    with contextlib.suppress(Exception):
                        icon_holder["icon"].icon = _create_shield_icon(new_color)
                        icon_holder[
                            "icon"
                        ].title = f"{APP_DISPLAY_NAME} ({country or new_color.upper()})"
                interval_sec = max(0.05, watchdog._config.watchdog.poll_interval_ms / 1000.0)
                watchdog._stop_event.wait(timeout=interval_sec)
        finally:
            if icon_holder["icon"] is not None:
                with contextlib.suppress(Exception):
                    icon_holder["icon"].stop()

    worker = threading.Thread(target=_watchdog_worker, daemon=True)
    worker.start()

    try:
        icon.run()
    except Exception:
        watchdog.stop()
    finally:
        watchdog.stop()
        worker.join(timeout=2.0)
        system.release_single_instance_lock()
    return 0
