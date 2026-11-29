"""Linux application discovery for Claude Desktop, VS Code, and Claude Code."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from proxy_leash.constants import LINUX_CLAUDE_PACKAGE, LINUX_VSCODE_PACKAGE
from proxy_leash.core.interfaces import AppDiscovery
from proxy_leash.core.models import DiscoveredApp

if TYPE_CHECKING:
    from proxy_leash.core.models import ShieldConfig
    from proxy_leash.platforms.linux.system import LinuxSystemContext


def _query_rpm_version(package_name: str) -> str | None:
    rpm = shutil.which("rpm")
    if not rpm:
        return None
    res = subprocess.run(
        [rpm, "-q", "--qf", "%{VERSION}-%{RELEASE}", package_name],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return None


class LinuxAppDiscovery(AppDiscovery):
    """Discovers protected applications on RED OS 8 / RHEL-family Linux hosts."""

    def __init__(self, system: LinuxSystemContext) -> None:
        self.system = system

    def find_claude_desktop(self) -> DiscoveredApp:
        """Locate claude-desktop-unofficial package and binary paths."""
        version = _query_rpm_version(LINUX_CLAUDE_PACKAGE)
        candidates = [
            Path("/usr/bin/claude-desktop"),
            Path("/usr/bin/claude-desktop-unofficial"),
            Path("/usr/lib/claude-desktop/claude-desktop"),
            Path("/opt/claude-desktop/claude-desktop"),
        ]
        found_exes = tuple(path for path in candidates if path.exists())
        installed = version is not None or bool(found_exes)
        root_path = found_exes[0].parent if found_exes else None
        return DiscoveredApp(
            name=LINUX_CLAUDE_PACKAGE,
            installed=installed,
            version=version,
            root_path=root_path,
            executables=found_exes,
        )

    def find_vscode(self) -> DiscoveredApp:
        """Locate VS Code binary and RPM version."""
        version = _query_rpm_version(LINUX_VSCODE_PACKAGE)
        code_bin = shutil.which("code")
        exes = (Path(code_bin),) if code_bin else ()
        return DiscoveredApp(
            name="vscode",
            installed=version is not None or bool(exes),
            version=version,
            root_path=exes[0].parent if exes else None,
            executables=exes,
        )

    def find_vscode_claude_extension(self) -> DiscoveredApp:
        """Locate anthropic.claude-code extension directory inside user ~/.vscode."""
        ext_root = self.system.get_target_user_home() / ".vscode" / "extensions"
        if not ext_root.is_dir():
            return DiscoveredApp(name="anthropic.claude-code", installed=False)

        matches = sorted(ext_root.glob("anthropic.claude-code*"), reverse=True)
        if not matches:
            return DiscoveredApp(name="anthropic.claude-code", installed=False)

        latest = matches[0]
        version = latest.name.removeprefix("anthropic.claude-code-")
        exes: list[Path] = []
        for match_dir in matches:
            for bin_path in match_dir.rglob("claude"):
                if bin_path.is_file():
                    exes.append(bin_path)

        return DiscoveredApp(
            name="anthropic.claude-code",
            installed=True,
            version=version or None,
            root_path=latest,
            executables=tuple(exes),
        )

    def find_claude_cli(self) -> DiscoveredApp:
        """Locate standalone claude CLI binary if present."""
        user_home = self.system.get_target_user_home()
        local_bin = user_home / ".local" / "bin" / "claude"
        which_bin = shutil.which("claude")
        found: list[Path] = []
        if local_bin.is_file():
            found.append(local_bin)
        if which_bin:
            resolved = Path(which_bin)
            if resolved not in found:
                found.append(resolved)

        return DiscoveredApp(
            name="claude-cli",
            installed=bool(found),
            root_path=found[0].parent if found else None,
            executables=tuple(found),
        )

    def collect_target_executables(self, config: ShieldConfig) -> list[Path]:
        """Collect executables for all enabled targets."""
        paths: list[Path] = []
        if config.targets.claude_desktop:
            paths.extend(self.find_claude_desktop().executables)
        if config.targets.vscode_claude_code:
            paths.extend(self.find_vscode_claude_extension().executables)
        if config.targets.claude_cli:
            paths.extend(self.find_claude_cli().executables)
        return paths
