"""Linux package manager (dnf) with forced proxy routing for RED OS 8."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import httpx

from proxy_leash.constants import (
    LINUX_CLAUDE_PACKAGE,
    LINUX_CLAUDE_REPO_URL,
    LINUX_VSCODE_PACKAGE,
)
from proxy_leash.core.interfaces import PackageManager
from proxy_leash.core.models import CheckResult

if TYPE_CHECKING:
    from collections.abc import Callable

    from proxy_leash.core.models import ProxyConfig

    CommandRunner = Callable[[list[str], dict[str, str] | None], subprocess.CompletedProcess[str]]

logger = logging.getLogger("proxy_leash.linux.packages")

DEFAULT_CLAUDE_REPO_PATH = Path("/etc/yum.repos.d/claude-desktop-unofficial.repo")


def _default_runner(
    cmd: list[str],
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)


def build_dnf_proxy_command(
    dnf_bin: str,
    action: str,
    package: str,
    proxy: ProxyConfig,
) -> list[str]:
    """Build a dnf command strictly routed through the configured proxy."""
    return [
        dnf_bin,
        action,
        "-y",
        f"--setopt=proxy={proxy.url}",
        "--refresh",
        package,
    ]


class LinuxPackageManager(PackageManager):
    """Installs and updates Claude Desktop and VS Code through dnf + proxy."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        repo_path: Path = DEFAULT_CLAUDE_REPO_PATH,
        dnf_bin: str | None = None,
    ) -> None:
        self._runner = runner if runner is not None else _default_runner
        self.repo_path = repo_path
        self._dnf_bin = dnf_bin

    def _resolve_dnf(self) -> str:
        if self._dnf_bin is not None:
            return self._dnf_bin
        found = shutil.which("dnf")
        if not found:
            raise RuntimeError("dnf package manager not found on this Linux system")
        return found

    def _proxy_env(self, proxy: ProxyConfig) -> dict[str, str]:
        env = dict(os.environ)
        env["HTTP_PROXY"] = proxy.url
        env["HTTPS_PROXY"] = proxy.url
        env["http_proxy"] = proxy.url
        env["https_proxy"] = proxy.url
        return env

    def ensure_claude_repo(self, proxy: ProxyConfig) -> None:
        """Download claude-desktop-unofficial.repo strictly through the proxy."""
        if self.repo_path.is_file():
            return
        logger.info("Fetching %s via proxy %s", LINUX_CLAUDE_REPO_URL, proxy.url)
        with httpx.Client(proxy=proxy.url, trust_env=False, timeout=15.0) as client:
            response = client.get(LINUX_CLAUDE_REPO_URL)
            response.raise_for_status()
            content = response.text
        self.repo_path.parent.mkdir(parents=True, exist_ok=True)
        self.repo_path.write_text(content, encoding="utf-8")

    def install_claude_desktop(self, proxy: ProxyConfig) -> None:
        """Add unofficial RPM repo and install claude-desktop-unofficial via proxy."""
        self.ensure_claude_repo(proxy)
        dnf = self._resolve_dnf()
        cmd = build_dnf_proxy_command(dnf, "install", LINUX_CLAUDE_PACKAGE, proxy)
        res = self._runner(cmd, self._proxy_env(proxy))
        if res.returncode != 0:
            raise RuntimeError(f"dnf install {LINUX_CLAUDE_PACKAGE} failed: {res.stderr.strip()}")

    def update_claude_desktop(self, proxy: ProxyConfig) -> None:
        """Upgrade claude-desktop-unofficial strictly through the proxy."""
        self.ensure_claude_repo(proxy)
        dnf = self._resolve_dnf()
        cmd = build_dnf_proxy_command(dnf, "upgrade", LINUX_CLAUDE_PACKAGE, proxy)
        res = self._runner(cmd, self._proxy_env(proxy))
        if res.returncode != 0:
            raise RuntimeError(f"dnf upgrade {LINUX_CLAUDE_PACKAGE} failed: {res.stderr.strip()}")

    def update_vscode(self, proxy: ProxyConfig) -> None:
        """Upgrade VS Code (code) strictly through the proxy."""
        dnf = self._resolve_dnf()
        cmd = build_dnf_proxy_command(dnf, "upgrade", LINUX_VSCODE_PACKAGE, proxy)
        res = self._runner(cmd, self._proxy_env(proxy))
        if res.returncode != 0:
            raise RuntimeError(f"dnf upgrade {LINUX_VSCODE_PACKAGE} failed: {res.stderr.strip()}")

    def run_post_update_doctor(self) -> CheckResult:
        """Run claude-desktop --doctor when available to validate installation health."""
        binary = shutil.which("claude-desktop") or shutil.which(LINUX_CLAUDE_PACKAGE)
        if not binary:
            return CheckResult(
                name="claude_desktop_doctor",
                passed=False,
                detail="claude-desktop binary not found in PATH",
            )

        res = self._runner([binary, "--doctor"], None)
        summary = (res.stdout or res.stderr).strip().splitlines()
        detail = summary[-1] if summary else f"exit code {res.returncode}"
        return CheckResult(
            name="claude_desktop_doctor",
            passed=res.returncode == 0,
            detail=detail,
        )
