"""Windows discovery for MSIX Claude (AppModel + multi-drive), Squirrel, and VS Code."""

from __future__ import annotations

import contextlib
import logging
import os
import re
import shutil
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import psutil

from proxy_leash.core.interfaces import AppDiscovery
from proxy_leash.core.models import DiscoveredApp

if TYPE_CHECKING:
    from collections.abc import Iterable

    from proxy_leash.core.models import ShieldConfig
    from proxy_leash.platforms.windows.system import WindowsSystemContext

logger = logging.getLogger("proxy_leash.windows.discovery")

APPMODEL_PACKAGES_REG_PATH = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows"
    r"\CurrentVersion\AppModel\Repository\Packages"
)

MSIX_VERSION_RE = re.compile(r"^Claude_([0-9]+(?:\.[0-9]+)*)_", re.IGNORECASE)


def parse_msix_version(folder_name: str) -> str | None:
    """Extract version number from an MSIX package folder like Claude_0.9.3.0_x64__..."""
    match = MSIX_VERSION_RE.match(folder_name)
    return match.group(1) if match else None


def collect_executables_in_dirs(roots: Iterable[Path]) -> tuple[Path, ...]:
    """Recursively enumerate all *.exe files under given directories (case-insensitive dedup)."""
    seen: set[str] = set()
    found: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        try:
            iterator = root.rglob("*")
        except OSError:
            continue
        for entry in iterator:
            try:
                if not entry.is_file() or entry.suffix.lower() != ".exe":
                    continue
                key = str(entry).lower()
                if key not in seen:
                    seen.add(key)
                    found.append(entry)
            except OSError:
                continue
    return tuple(sorted(found, key=lambda p: str(p).lower()))


def query_appmodel_claude_roots() -> list[tuple[Path, str | None]]:
    """Query HKCU AppModel registry for MSIX Claude Desktop PackageRootFolder entries."""
    if sys.platform != "win32":
        return []

    import winreg

    roots: list[tuple[Path, str | None]] = []
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, APPMODEL_PACKAGES_REG_PATH)
    except OSError:
        return roots

    with key:
        index = 0
        while True:
            try:
                subkey_name = winreg.EnumKey(key, index)
            except OSError:
                break
            index += 1
            if not subkey_name.lower().startswith("claude_"):
                continue
            try:
                with winreg.OpenKey(key, subkey_name) as subkey:
                    folder, _ = winreg.QueryValueEx(subkey, "PackageRootFolder")
                    if isinstance(folder, str) and folder:
                        root = Path(folder)
                        if root.is_dir():
                            roots.append((root, parse_msix_version(subkey_name)))
            except OSError:
                continue
    return roots


def get_ready_fixed_drive_roots() -> list[Path]:
    """Return mountpoint roots of all ready fixed local drives (C:, D:, E:, ...)."""
    drives: list[Path] = []
    for part in psutil.disk_partitions(all=False):
        if not part.mountpoint:
            continue
        candidate = Path(part.mountpoint)
        if candidate not in drives and candidate.exists():
            drives.append(candidate)
    return drives


def scan_drives_for_windowsapps_claude(
    drive_roots: Iterable[Path],
) -> list[tuple[Path, str | None]]:
    """Scan all ready drives for WindowsApps\\Claude_* MSIX folders."""
    results: list[tuple[Path, str | None]] = []
    for drive in drive_roots:
        for base in (drive / "Program Files" / "WindowsApps", drive / "WindowsApps"):
            if not base.is_dir():
                continue
            with contextlib.suppress(OSError):
                for entry in base.glob("Claude_*"):
                    if entry.is_dir():
                        results.append((entry, parse_msix_version(entry.name)))
    return results


class WindowsAppDiscovery(AppDiscovery):
    """Discovers Claude Desktop (MSIX/Squirrel), VS Code, and Claude Code on Windows."""

    def __init__(
        self,
        system: WindowsSystemContext,
        *,
        drive_roots: list[Path] | None = None,
        skip_registry: bool = False,
    ) -> None:
        self.system = system
        self._drive_roots = drive_roots
        self._skip_registry = skip_registry

    def _local_app_data(self) -> Path:
        env_val = os.environ.get("LOCALAPPDATA", "").strip()
        if env_val and self.system.get_target_user_home() == Path.home():
            return Path(env_val)
        return self.system.get_target_user_home() / "AppData" / "Local"

    def find_claude_desktop(self) -> DiscoveredApp:
        """Locate Claude Desktop across AppModel registry, all fixed drives, and Squirrel."""
        discovered_roots: list[Path] = []
        seen_keys: set[str] = set()
        version: str | None = None

        def _add_root(root: Path, ver: str | None) -> None:
            nonlocal version
            key = str(root).lower()
            if key not in seen_keys and root.is_dir():
                seen_keys.add(key)
                discovered_roots.append(root)
            if version is None and ver is not None:
                version = ver

        # 1. HKCU AppModel registry (most reliable for current MSIX package)
        if not self._skip_registry:
            for root, ver in query_appmodel_claude_roots():
                _add_root(root, ver)

        # 2. Multi-drive WindowsApps scan (handles apps moved to D:, E:, etc.)
        drives = (
            self._drive_roots if self._drive_roots is not None else get_ready_fixed_drive_roots()
        )
        for root, ver in scan_drives_for_windowsapps_claude(drives):
            _add_root(root, ver)

        # 3. Classic Squirrel installation (%LocalAppData%\AnthropicClaude)
        squirrel_dir = self._local_app_data() / "AnthropicClaude"
        if squirrel_dir.is_dir():
            squirrel_ver: str | None = None
            app_dirs = sorted(squirrel_dir.glob("app-*"), reverse=True)
            if app_dirs:
                squirrel_ver = app_dirs[0].name.removeprefix("app-")
            _add_root(squirrel_dir, squirrel_ver)

        executables = collect_executables_in_dirs(discovered_roots)
        installed = bool(discovered_roots and executables)
        return DiscoveredApp(
            name="Claude Desktop",
            installed=installed,
            version=version,
            root_path=discovered_roots[0] if discovered_roots else None,
            executables=executables,
        )

    def find_vscode(self) -> DiscoveredApp:
        """Locate VS Code installation on Windows."""
        candidates = [
            self._local_app_data() / "Programs" / "Microsoft VS Code" / "Code.exe",
            Path(r"C:\Program Files\Microsoft VS Code\Code.exe"),
        ]
        found = [path for path in candidates if path.is_file()]
        if not found:
            which_code = shutil.which("code")
            if which_code:
                found.append(Path(which_code))
        return DiscoveredApp(
            name="vscode",
            installed=bool(found),
            root_path=found[0].parent if found else None,
            executables=tuple(found),
        )

    def find_vscode_claude_extension(self) -> DiscoveredApp:
        """Locate anthropic.claude-code extension and all bundled *.exe files."""
        ext_root = self.system.get_target_user_home() / ".vscode" / "extensions"
        if not ext_root.is_dir():
            return DiscoveredApp(name="anthropic.claude-code", installed=False)

        matches = sorted(ext_root.glob("anthropic.claude-code*"), reverse=True)
        if not matches:
            return DiscoveredApp(name="anthropic.claude-code", installed=False)

        latest = matches[0]
        version = latest.name.removeprefix("anthropic.claude-code-")
        executables = collect_executables_in_dirs(matches)
        return DiscoveredApp(
            name="anthropic.claude-code",
            installed=True,
            version=version or None,
            root_path=latest,
            executables=executables,
        )

    def find_claude_cli(self) -> DiscoveredApp:
        """Locate standalone Claude CLI executable on Windows if present."""
        user_home = self.system.get_target_user_home()
        candidates = [user_home / ".local" / "bin" / "claude.exe"]
        found = [path for path in candidates if path.is_file()]
        which_claude = shutil.which("claude")
        if which_claude:
            resolved = Path(which_claude)
            if resolved.suffix.lower() == ".exe" and resolved not in found:
                found.append(resolved)
        return DiscoveredApp(
            name="claude-cli",
            installed=bool(found),
            root_path=found[0].parent if found else None,
            executables=tuple(found),
        )

    def collect_target_executables(self, config: ShieldConfig) -> list[Path]:
        """Collect deduplicated list of all *.exe paths for enabled targets."""
        seen: set[str] = set()
        result: list[Path] = []

        def _extend(paths: Iterable[Path]) -> None:
            for path in paths:
                if path.suffix.lower() != ".exe":
                    continue
                key = str(path).lower()
                if key not in seen:
                    seen.add(key)
                    result.append(path)

        if config.targets.claude_desktop:
            _extend(self.find_claude_desktop().executables)
        if config.targets.vscode_claude_code:
            _extend(self.find_vscode_claude_extension().executables)
        if config.targets.claude_cli:
            _extend(self.find_claude_cli().executables)

        return result
