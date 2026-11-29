"""24/7 Watchdog: proxy liveness, Geo-Fencing, anti-bypass, and tree kill-switch."""

from __future__ import annotations

import contextlib
import logging
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

import psutil

from proxy_leash.constants import APP_DISPLAY_NAME
from proxy_leash.core.config import ConfigError, ConfigManager
from proxy_leash.core.geoip import GeoIPChecker
from proxy_leash.core.i18n import resolve_language, tr
from proxy_leash.core.models import ShieldConfig, UnauthorizedAction
from proxy_leash.core.proxy import is_port_open

if TYPE_CHECKING:
    from collections.abc import Callable

    from proxy_leash.core.interfaces import Notifier, SystemContext

logger = logging.getLogger("proxy_leash.watchdog")

WATCHDOG_LOCK_NAME = "proxy-leash-watchdog"
ALERT_COOLDOWN_SEC = 5.0

VSCODE_IDE_NAMES: frozenset[str] = frozenset(
    {"code", "code.exe", "code-insiders", "code-insiders.exe"}
)

CLAUDE_DESKTOP_NAMES: frozenset[str] = frozenset(
    {
        "claude",
        "claude.exe",
        "claude-desktop",
        "claude-desktop-unofficial",
    }
)

CLAUDE_HELPER_NAMES: frozenset[str] = frozenset(
    {
        "cowork",
        "cowork.exe",
        "cowork-svc",
        "cowork-svc.exe",
        "cowork-vm-service",
        "cowork-vm-service.exe",
        "claude-cowork",
        "claude-ssh-broker",
        "claude-ssh-broker.exe",
        "claude-ssh-proxy",
        "claude-ssh-proxy.exe",
    }
)

WATCHED_PROC_NAMES: frozenset[str] = (
    CLAUDE_DESKTOP_NAMES | CLAUDE_HELPER_NAMES | {"electron", "electron.exe"}
)


class TargetKind(StrEnum):
    """Classification of a monitored target process."""

    CLAUDE_DESKTOP_MAIN = "claude_desktop_main"
    CLAUDE_DESKTOP_CHILD = "claude_desktop_child"
    VSCODE_CLAUDE_EXT = "vscode_claude_ext"
    CLAUDE_CLI = "claude_cli"


@dataclass(frozen=True, slots=True)
class ProcessSnapshot:
    """Normalized metadata for a single OS process of interest."""

    pid: int
    ppid: int
    name: str
    cmdline: tuple[str, ...]
    exe: str
    create_time: float = 0.0
    parent_name: str = ""


@dataclass(frozen=True, slots=True)
class ClassifiedProcess:
    """Process mapped to a specific protected target kind."""

    snapshot: ProcessSnapshot
    kind: TargetKind


def is_vscode_ide_name(name: str) -> bool:
    """Return True if process name belongs to the VS Code IDE host itself."""
    return name.lower() in VSCODE_IDE_NAMES


def _looks_like_vscode_extension(snapshot: ProcessSnapshot) -> bool:
    joined = " ".join((snapshot.exe, *snapshot.cmdline)).lower().replace("\\", "/")
    if "anthropic.claude-code" in joined:
        return True
    if snapshot.name.lower() in {"claude", "claude.exe"} and is_vscode_ide_name(
        snapshot.parent_name
    ):
        return True
    return "--output-format" in snapshot.cmdline and "--input-format" in snapshot.cmdline


def _looks_like_electron_child(snapshot: ProcessSnapshot) -> bool:
    if any(arg.startswith("--type=") for arg in snapshot.cmdline):
        return True
    if snapshot.name.lower() in CLAUDE_HELPER_NAMES:
        return True
    return snapshot.parent_name.lower() in CLAUDE_DESKTOP_NAMES


def _looks_like_claude_desktop(snapshot: ProcessSnapshot) -> bool:
    lower_name = snapshot.name.lower()
    lower_exe = snapshot.exe.lower().replace("\\", "/")
    if lower_name in CLAUDE_HELPER_NAMES:
        return True
    if lower_name in {"electron", "electron.exe"}:
        return "claude-desktop" in " ".join(snapshot.cmdline).lower() or "claude" in lower_exe
    if lower_name in CLAUDE_DESKTOP_NAMES:
        if _looks_like_vscode_extension(snapshot):
            return False
        # Standalone CLI usually lives in .local/bin, npm, or nvm directories
        cli_markers = ("/.local/bin/", "/npm/", "/node_modules/", "/.nvm/")
        return not any(marker in lower_exe for marker in cli_markers)
    return False


def classify_process(
    snapshot: ProcessSnapshot,
    config: ShieldConfig,
) -> ClassifiedProcess | None:
    """Classify a process snapshot into a monitored target kind, or None to ignore."""
    if is_vscode_ide_name(snapshot.name):
        return None

    if _looks_like_vscode_extension(snapshot):
        if config.targets.vscode_claude_code:
            return ClassifiedProcess(snapshot=snapshot, kind=TargetKind.VSCODE_CLAUDE_EXT)
        return None

    if _looks_like_claude_desktop(snapshot):
        if not config.targets.claude_desktop:
            return None
        kind = (
            TargetKind.CLAUDE_DESKTOP_CHILD
            if _looks_like_electron_child(snapshot)
            else TargetKind.CLAUDE_DESKTOP_MAIN
        )
        return ClassifiedProcess(snapshot=snapshot, kind=kind)

    if config.targets.claude_cli and snapshot.name.lower() in {"claude", "claude.exe"}:
        return ClassifiedProcess(snapshot=snapshot, kind=TargetKind.CLAUDE_CLI)

    return None


def has_valid_proxy_flag(snapshot: ProcessSnapshot, config: ShieldConfig) -> bool:
    """Return True if a root Claude Desktop process carries the required --proxy-server flag."""
    expected_full = f"--proxy-server={config.proxy.chromium_proxy_server}"
    expected_host_port = f"{config.proxy.host}:{config.proxy.port}"

    for idx, arg in enumerate(snapshot.cmdline):
        if arg == expected_full:
            return True
        if arg.startswith("--proxy-server=") and expected_host_port in arg:
            return True
        if arg == "--proxy-server" and idx + 1 < len(snapshot.cmdline):
            next_arg = snapshot.cmdline[idx + 1]
            if expected_host_port in next_arg:
                return True
    return False


def scan_protected_processes(config: ShieldConfig) -> list[ClassifiedProcess]:
    """Two-phase low-CPU process scan returning active protected targets."""
    # Phase 1: lightweight pass reading only pid, ppid, name
    pid_to_name: dict[int, str] = {}
    candidates: list[tuple[psutil.Process, int, int, str]] = []

    for proc in psutil.process_iter(attrs=["pid", "ppid", "name"]):
        with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pid = int(proc.info["pid"])
            ppid = int(proc.info.get("ppid") or 0)
            name = str(proc.info.get("name") or "")
            pid_to_name[pid] = name
            if name.lower() in WATCHED_PROC_NAMES:
                candidates.append((proc, pid, ppid, name))

    # Phase 2: inspect cmdline & exe strictly for matching candidates
    classified: list[ClassifiedProcess] = []
    for proc, pid, ppid, name in candidates:
        with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            cmdline = tuple(proc.cmdline())
            exe = proc.exe() or ""
            create_time = float(proc.create_time())
            snapshot = ProcessSnapshot(
                pid=pid,
                ppid=ppid,
                name=name,
                cmdline=cmdline,
                exe=exe,
                create_time=create_time,
                parent_name=pid_to_name.get(ppid, ""),
            )
            match = classify_process(snapshot, config)
            if match is not None:
                classified.append(match)

    return classified


def kill_process_tree(pid: int) -> list[int]:
    """Forcefully terminate a process and all its descendants without ever touching VS Code."""
    killed: list[int] = []
    try:
        root = psutil.Process(pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return killed

    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
        if is_vscode_ide_name(root.name()):
            logger.warning("Refusing to terminate VS Code host process pid=%d", pid)
            return killed

    targets: list[psutil.Process] = []
    with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
        # Children first (bottom-up) so parents cannot respawn helpers during teardown
        for child in reversed(root.children(recursive=True)):
            with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied):
                if not is_vscode_ide_name(child.name()):
                    targets.append(child)
    targets.append(root)

    for proc in targets:
        with contextlib.suppress(psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            proc.kill()
            killed.append(proc.pid)

    _, alive = psutil.wait_procs(targets, timeout=1.5)
    if alive and sys.platform == "win32":
        taskkill = shutil.which("taskkill")
        if taskkill:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            with contextlib.suppress(OSError):
                subprocess.run(
                    [taskkill, "/F", "/T", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    creationflags=flags,
                )

    return killed


class ProxyWatchdog:
    """24/7 Kill-Switch & Anti-Bypass Watchdog state machine."""

    def __init__(
        self,
        config_manager: ConfigManager,
        notifier: Notifier,
        system: SystemContext | None = None,
        *,
        geo_checker: GeoIPChecker | None = None,
        port_checker: Callable[[str, int], bool] | None = None,
        process_scanner: Callable[[ShieldConfig], list[ClassifiedProcess]] | None = None,
        process_killer: Callable[[int], list[int]] | None = None,
        relaunch_callback: Callable[[ShieldConfig], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config_manager = config_manager
        self.notifier = notifier
        self.system = system
        self.geo_checker = geo_checker if geo_checker is not None else GeoIPChecker()
        self._port_checker = (
            port_checker
            if port_checker is not None
            else (lambda host, port: is_port_open(host, port, timeout=0.15))
        )
        self._process_scanner = (
            process_scanner if process_scanner is not None else scan_protected_processes
        )
        self._process_killer = process_killer if process_killer is not None else kill_process_tree
        self._relaunch_callback = relaunch_callback
        self._clock = clock

        self._stop_event = threading.Event()
        self._config: ShieldConfig = config_manager.load_or_default()
        self._config_mtime: float | None = self._get_config_mtime()
        self._last_geo_check_at: float | None = None
        self._geo_valid: bool | None = None
        self._last_geo_reason: str = ""
        self._last_country: str = ""
        self._last_proxy_open: bool = False
        self._last_alert_key: str = ""
        self._last_alert_at: float = 0.0

    def _get_config_mtime(self) -> float | None:
        try:
            return self.config_manager.path.stat().st_mtime
        except OSError:
            return None

    def _reload_config_if_changed(self) -> ShieldConfig:
        current_mtime = self._get_config_mtime()
        if current_mtime is not None and current_mtime != self._config_mtime:
            try:
                self._config = self.config_manager.load()
                self._config_mtime = current_mtime
                # Force fresh Geo-IP evaluation on policy/proxy update
                self._last_geo_check_at = None
                self._geo_valid = None
                logger.info("Reloaded updated configuration from %s", self.config_manager.path)
            except ConfigError as exc:
                logger.error("Keeping previous config after reload failure: %s", exc)
        return self._config

    def _notify_once(self, alert_key: str, title: str, message: str) -> None:
        now = self._clock()
        if alert_key == self._last_alert_key and (now - self._last_alert_at) < ALERT_COOLDOWN_SEC:
            return
        self._last_alert_key = alert_key
        self._last_alert_at = now
        self.notifier.notify_error(title, message)

    def _kill_targets(self, targets: list[ClassifiedProcess]) -> list[int]:
        terminated: list[int] = []
        seen_pids: set[int] = set()
        # Kill root desktop processes and VS Code extension processes first
        ordered = sorted(
            targets,
            key=lambda item: 0 if item.kind is not TargetKind.CLAUDE_DESKTOP_CHILD else 1,
        )
        for item in ordered:
            pid = item.snapshot.pid
            if pid in seen_pids:
                continue
            killed_pids = self._process_killer(pid)
            seen_pids.update(killed_pids)
            seen_pids.add(pid)
            terminated.extend(killed_pids)
        return terminated

    def _handle_unauthorized_launches(
        self,
        config: ShieldConfig,
        targets: list[ClassifiedProcess],
    ) -> list[ClassifiedProcess]:
        """Intercept root Claude Desktop launches missing --proxy-server=."""
        remaining: list[ClassifiedProcess] = []
        unauthorized_roots: list[ClassifiedProcess] = []

        for item in targets:
            if item.kind is TargetKind.CLAUDE_DESKTOP_MAIN and not has_valid_proxy_flag(
                item.snapshot, config
            ):
                unauthorized_roots.append(item)
            else:
                remaining.append(item)

        if not unauthorized_roots:
            return targets

        for item in unauthorized_roots:
            logger.warning(
                "Unauthorized launch detected (pid=%d, cmdline=%s); terminating tree",
                item.snapshot.pid,
                item.snapshot.cmdline,
            )
            self._process_killer(item.snapshot.pid)

        if (
            config.watchdog.unauthorized_launch_action is UnauthorizedAction.RELAUNCH
            and self._relaunch_callback is not None
        ):
            self._notify_once(
                "unauthorized-relaunch",
                f"{APP_DISPLAY_NAME}: Launch Redirected",
                "Direct launch without proxy flags was blocked and restarted via Proxy Leash.",
            )
            self._relaunch_callback(config)
        else:
            lang = resolve_language(config.language)
            self._notify_once(
                "unauthorized-block",
                tr("alert_direct_launch_title", lang),
                tr("alert_direct_launch_msg", lang),
            )

        # Exclude children belonging to killed unauthorized roots from this tick
        killed_root_pids = {item.snapshot.pid for item in unauthorized_roots}
        return [item for item in remaining if item.snapshot.ppid not in killed_root_pids]

    def tick(self) -> None:
        """Execute a single Watchdog enforcement cycle."""
        config = self._reload_config_if_changed()
        if not config.enabled:
            return

        now = self._clock()
        proxy_open = self._port_checker(config.proxy.host, config.proxy.port)
        targets = self._process_scanner(config)

        # 1. Intercept unauthorized direct launches immediately (even if proxy is up)
        if targets:
            targets = self._handle_unauthorized_launches(config, targets)

        # 2. Enforce proxy port liveness
        if not proxy_open:
            self._last_proxy_open = False
            self._geo_valid = False
            if targets:
                logger.error(
                    "Proxy %s:%d is unreachable; terminating %d protected process(es)",
                    config.proxy.host,
                    config.proxy.port,
                    len(targets),
                )
                self._kill_targets(targets)
                lang = resolve_language(config.language)
                endpoint = f"{config.proxy.host}:{config.proxy.port}"
                self._notify_once(
                    "proxy-down",
                    tr("alert_proxy_down_title", lang),
                    tr("alert_proxy_down_msg", lang, endpoint=endpoint),
                )
            return

        proxy_just_recovered = not self._last_proxy_open
        self._last_proxy_open = True

        # 3. Periodic / on-demand Geo-IP verification while protected targets are active
        if not targets:
            return

        geo_stale = (
            self._last_geo_check_at is None
            or proxy_just_recovered
            or (now - self._last_geo_check_at) >= config.watchdog.geoip_interval_sec
        )
        if geo_stale:
            self.geo_checker.endpoints = tuple(config.watchdog.geoip_endpoints)
            decision = self.geo_checker.check(config.proxy, config.geo_fencing)
            self._last_geo_check_at = now
            self._geo_valid = decision.allowed
            self._last_geo_reason = decision.reason
            if decision.allowed and decision.geo is not None:
                logger.debug(
                    "Geo-IP verified: ip=%s country=%s",
                    decision.geo.ip,
                    decision.geo.country_code,
                )

        if self._geo_valid is False:
            logger.error(
                "Geo-Fencing violation (%s); terminating protected processes", self._last_geo_reason
            )
            self._kill_targets(targets)
            self._notify_once(
                f"geo-violation:{self._last_geo_reason}",
                f"{APP_DISPLAY_NAME}: Geo-Fencing Kill-Switch",
                f"Protected Claude processes were terminated: {self._last_geo_reason}.",
            )

    @property
    def tray_state(self) -> tuple[str, str, str]:
        """Return (status_color: 'green'|'yellow'|'red', country, lang) for tray icon."""
        lang = resolve_language(self._config.language)
        if not self._config.enabled:
            return ("yellow", "", lang)
        if not self._last_proxy_open or self._geo_valid is False:
            return ("red", "", lang)
        return ("green", self._last_country or self._config.geo_fencing.policy, lang)

    def stop(self) -> None:
        """Signal the watchdog main loop to terminate gracefully."""
        self._stop_event.set()

    def run_forever(self) -> int:
        """Acquire single-instance lock and run the 24/7 monitoring loop."""
        if self.system is not None and not self.system.acquire_single_instance_lock(
            WATCHDOG_LOCK_NAME
        ):
            logger.info("Watchdog instance is already running; exiting cleanly")
            return 0

        logger.info("Starting %s 24/7 Watchdog", APP_DISPLAY_NAME)
        try:
            while not self._stop_event.is_set():
                try:
                    self.tick()
                except Exception:
                    logger.exception("Unhandled error inside Watchdog tick")
                interval_sec = max(0.05, self._config.watchdog.poll_interval_ms / 1000.0)
                self._stop_event.wait(timeout=interval_sec)
        finally:
            if self.system is not None:
                self.system.release_single_instance_lock()
            logger.info("Watchdog stopped")
        return 0
