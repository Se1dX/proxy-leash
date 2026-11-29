"""Unit tests for the 24/7 Watchdog kill-switch and anti-bypass logic."""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx

from proxy_leash.core.config import ConfigManager
from proxy_leash.core.geoip import GeoIPChecker
from proxy_leash.core.interfaces import Notifier
from proxy_leash.core.models import (
    GeoFencingConfig,
    ProxyConfig,
    ShieldConfig,
    TargetsConfig,
    UnauthorizedAction,
    WatchdogConfig,
)
from proxy_leash.core.watchdog import (
    ClassifiedProcess,
    ProcessSnapshot,
    ProxyWatchdog,
    TargetKind,
    classify_process,
    has_valid_proxy_flag,
)

if TYPE_CHECKING:
    from pathlib import Path


class _RecordingNotifier(Notifier):
    def __init__(self) -> None:
        self.errors: list[tuple[str, str]] = []

    def notify_error(self, title: str, message: str) -> None:
        self.errors.append((title, message))

    def notify_warning(self, title: str, message: str) -> None:
        pass

    def notify_info(self, title: str, message: str) -> None:
        pass


def _make_geo_checker(country: str, *, fail: bool = False) -> GeoIPChecker:
    def _handler(request: httpx.Request) -> httpx.Response:
        if fail:
            raise httpx.ConnectError("down", request=request)
        return httpx.Response(200, text=f'{{"ip":"198.51.100.9","country":"{country}"}}')

    checker = GeoIPChecker()
    orig_lookup = checker.lookup

    def _patched_lookup(proxy: ProxyConfig, *, transport: httpx.BaseTransport | None = None):
        return orig_lookup(proxy, transport=httpx.MockTransport(_handler))

    checker.lookup = _patched_lookup  # type: ignore[method-assign]
    return checker


def test_electron_child_processes_are_not_flagged_as_unauthorized() -> None:
    cfg = ShieldConfig()
    main_proc = ProcessSnapshot(
        pid=100,
        ppid=1,
        name="claude.exe",
        cmdline=("claude.exe", "--proxy-server=http://127.0.0.1:10809"),
        exe=r"C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe",
    )
    renderer_proc = ProcessSnapshot(
        pid=101,
        ppid=100,
        name="claude.exe",
        cmdline=("claude.exe", "--type=renderer"),
        exe=r"C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe",
        parent_name="claude.exe",
    )
    cowork_proc = ProcessSnapshot(
        pid=102,
        ppid=100,
        name="cowork-vm-service.exe",
        cmdline=("cowork-vm-service.exe",),
        exe=r"C:\Program Files\WindowsApps\Claude_1.0\app\cowork-vm-service.exe",
        parent_name="claude.exe",
    )

    c_main = classify_process(main_proc, cfg)
    c_rend = classify_process(renderer_proc, cfg)
    c_cowork = classify_process(cowork_proc, cfg)

    assert c_main is not None
    assert c_main.kind is TargetKind.CLAUDE_DESKTOP_MAIN
    assert has_valid_proxy_flag(main_proc, cfg) is True
    assert c_rend is not None
    assert c_rend.kind is TargetKind.CLAUDE_DESKTOP_CHILD
    assert c_cowork is not None
    assert c_cowork.kind is TargetKind.CLAUDE_DESKTOP_CHILD


def test_vscode_host_is_never_classified_but_extension_is() -> None:
    cfg = ShieldConfig()
    vscode_host = ProcessSnapshot(
        pid=200,
        ppid=1,
        name="Code.exe",
        cmdline=("Code.exe",),
        exe=r"C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe",
    )
    ext_proc = ProcessSnapshot(
        pid=201,
        ppid=200,
        name="claude.exe",
        cmdline=("claude.exe", "--output-format", "stream-json"),
        exe=r"C:\Users\dev\.vscode\extensions\anthropic.claude-code-2.0\resources\claude.exe",
        parent_name="Code.exe",
    )

    assert classify_process(vscode_host, cfg) is None
    c_ext = classify_process(ext_proc, cfg)
    assert c_ext is not None
    assert c_ext.kind is TargetKind.VSCODE_CLAUDE_EXT


def test_watchdog_blocks_unauthorized_direct_launch(tmp_path: Path) -> None:
    mgr = ConfigManager(tmp_path / "config.json")
    mgr.save(
        ShieldConfig(
            language="en",
            watchdog=WatchdogConfig(unauthorized_launch_action=UnauthorizedAction.BLOCK),
        )
    )
    notifier = _RecordingNotifier()
    killed: list[int] = []

    unprotected = ClassifiedProcess(
        snapshot=ProcessSnapshot(
            pid=555,
            ppid=1,
            name="claude.exe",
            cmdline=("claude.exe",),
            exe=r"C:\Program Files\WindowsApps\Claude_1.0\claude.exe",
        ),
        kind=TargetKind.CLAUDE_DESKTOP_MAIN,
    )

    wd = ProxyWatchdog(
        mgr,
        notifier,
        geo_checker=_make_geo_checker("GB"),
        port_checker=lambda _h, _p: True,
        process_scanner=lambda _cfg: [unprotected],
        process_killer=lambda pid: (killed.append(pid), [pid])[1],
        clock=lambda: 100.0,
    )
    wd.tick()

    assert killed == [555]
    assert len(notifier.errors) == 1
    assert "Direct Launch Blocked" in notifier.errors[0][0]


def test_watchdog_kills_targets_when_proxy_drops_leaving_vscode_intact(tmp_path: Path) -> None:
    mgr = ConfigManager(tmp_path / "config.json")
    mgr.save(ShieldConfig(language="en"))
    notifier = _RecordingNotifier()
    killed: list[int] = []

    ext_target = ClassifiedProcess(
        snapshot=ProcessSnapshot(
            pid=701,
            ppid=700,
            name="claude.exe",
            cmdline=("claude.exe",),
            exe=r"C:\Users\dev\.vscode\extensions\anthropic.claude-code\claude.exe",
            parent_name="Code.exe",
        ),
        kind=TargetKind.VSCODE_CLAUDE_EXT,
    )

    wd = ProxyWatchdog(
        mgr,
        notifier,
        geo_checker=_make_geo_checker("GB"),
        port_checker=lambda _h, _p: False,
        process_scanner=lambda _cfg: [ext_target],
        process_killer=lambda pid: (killed.append(pid), [pid])[1],
        clock=lambda: 200.0,
    )
    wd.tick()

    assert killed == [701]
    assert 700 not in killed
    assert len(notifier.errors) == 1
    assert "Kill-Switch" in notifier.errors[0][0]


def test_watchdog_kills_targets_on_geo_violation(tmp_path: Path) -> None:
    mgr = ConfigManager(tmp_path / "config.json")
    mgr.save(
        ShieldConfig(
            language="en",
            geo_fencing=GeoFencingConfig(
                policy="GB",
                allowed_countries=["GB"],
                blocked_countries=["RU", "BY"],
            ),
        )
    )
    notifier = _RecordingNotifier()
    killed: list[int] = []

    protected_main = ClassifiedProcess(
        snapshot=ProcessSnapshot(
            pid=900,
            ppid=1,
            name="claude",
            cmdline=("claude", "--proxy-server=http://127.0.0.1:10809"),
            exe="/usr/bin/claude-desktop",
        ),
        kind=TargetKind.CLAUDE_DESKTOP_MAIN,
    )

    wd = ProxyWatchdog(
        mgr,
        notifier,
        geo_checker=_make_geo_checker("RU"),
        port_checker=lambda _h, _p: True,
        process_scanner=lambda _cfg: [protected_main],
        process_killer=lambda pid: (killed.append(pid), [pid])[1],
        clock=lambda: 300.0,
    )
    wd.tick()

    assert killed == [900]
    assert len(notifier.errors) == 1
    assert "blocked_countries" in notifier.errors[0][1]


def test_watchdog_idles_when_protection_paused(tmp_path: Path) -> None:
    mgr = ConfigManager(tmp_path / "config.json")
    mgr.save(ShieldConfig(enabled=False, targets=TargetsConfig(claude_desktop=True)))
    notifier = _RecordingNotifier()
    killed: list[int] = []

    wd = ProxyWatchdog(
        mgr,
        notifier,
        geo_checker=_make_geo_checker("RU"),
        port_checker=lambda _h, _p: False,
        process_scanner=lambda _cfg: [
            ClassifiedProcess(
                snapshot=ProcessSnapshot(pid=42, ppid=1, name="claude", cmdline=(), exe=""),
                kind=TargetKind.CLAUDE_DESKTOP_MAIN,
            )
        ],
        process_killer=lambda pid: (killed.append(pid), [pid])[1],
        clock=lambda: 400.0,
    )
    wd.tick()

    assert killed == []
    assert notifier.errors == []
