"""Surgical isolation of the VS Code Claude Code extension without proxying VS Code."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from proxy_leash.core.env_sync import build_proxy_env_vars
from proxy_leash.core.models import CheckResult

if TYPE_CHECKING:
    from proxy_leash.core.models import ShieldConfig

BACKUP_SUFFIX = ".proxy-leash.bak"
WRAPPER_SETTING_KEY = "claudeCode.claudeProcessWrapper"
ENV_SETTING_KEY = "claudeCode.environmentVariables"

MANAGED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "TZ",
    }
)


def strip_jsonc(raw: str) -> str:
    """Strip // comments, /* */ comments, and trailing commas from JSONC text."""
    no_comments: list[str] = []
    i = 0
    length = len(raw)
    in_string = False
    escaped = False

    while i < length:
        ch = raw[i]
        if in_string:
            no_comments.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            no_comments.append(ch)
            i += 1
            continue

        if ch == "/" and i + 1 < length and raw[i + 1] == "/":
            i += 2
            while i < length and raw[i] != "\n":
                i += 1
            continue

        if ch == "/" and i + 1 < length and raw[i + 1] == "*":
            i += 2
            while i + 1 < length and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue

        no_comments.append(ch)
        i += 1

    # Remove trailing commas before closing '}' or ']' outside string literals
    cleaned = "".join(no_comments)
    result: list[str] = []
    in_string = False
    escaped = False
    c_len = len(cleaned)
    j = 0
    while j < c_len:
        ch = cleaned[j]
        if in_string:
            result.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            j += 1
            continue

        if ch == '"':
            in_string = True
            result.append(ch)
            j += 1
            continue

        if ch == ",":
            look = j + 1
            while look < c_len and cleaned[look] in " \t\r\n":
                look += 1
            if look < c_len and cleaned[look] in "}]":
                j += 1
                continue

        result.append(ch)
        j += 1

    return "".join(result)


def load_jsonc_object(path: Path) -> dict[str, Any]:
    """Read a JSON/JSONC file into a dict, returning empty dict if absent."""
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8-sig")
    if not raw.strip():
        return {}
    parsed = json.loads(strip_jsonc(raw))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return parsed


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".settings-",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
    except OSError:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def get_vscode_settings_path(
    user_home: Path,
    *,
    platform_name: str | None = None,
) -> Path:
    """Return platform-standard VS Code User settings.json path."""
    plat = sys.platform if platform_name is None else platform_name
    if plat == "win32":
        return user_home / "AppData" / "Roaming" / "Code" / "User" / "settings.json"
    if plat == "darwin":
        return user_home / "Library" / "Application Support" / "Code" / "User" / "settings.json"
    return user_home / ".config" / "Code" / "User" / "settings.json"


def get_claude_code_settings_path(user_home: Path) -> Path:
    """Return user ~/.claude/settings.json path."""
    return user_home / ".claude" / "settings.json"


def _backup_path(target: Path) -> Path:
    return target.with_name(f"{target.name}{BACKUP_SUFFIX}")


def _ensure_backup(target: Path) -> None:
    backup = _backup_path(target)
    if target.is_file() and not backup.exists():
        shutil.copy2(target, backup)


def _merge_vscode_env_list(
    existing: Any,
    managed_vars: dict[str, str],
) -> list[dict[str, str]]:
    """Merge managed env vars into VS Code claudeCode.environmentVariables array."""
    preserved: list[dict[str, str]] = []
    if isinstance(existing, list):
        for entry in existing:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            value = entry.get("value")
            if isinstance(name, str) and isinstance(value, str) and name not in MANAGED_ENV_KEYS:
                preserved.append({"name": name, "value": value})

    for key, value in managed_vars.items():
        preserved.append({"name": key, "value": value})
    return preserved


class VSCodeIsolationManager:
    """Configures surgical Claude Code proxying while keeping VS Code direct."""

    def __init__(
        self,
        user_home: Path,
        *,
        vscode_settings_path: Path | None = None,
        claude_settings_path: Path | None = None,
        platform_name: str | None = None,
    ) -> None:
        self.user_home = user_home
        self.vscode_settings_path = (
            vscode_settings_path
            if vscode_settings_path is not None
            else get_vscode_settings_path(user_home, platform_name=platform_name)
        )
        self.claude_settings_path = (
            claude_settings_path
            if claude_settings_path is not None
            else get_claude_code_settings_path(user_home)
        )

    def apply(
        self,
        config: ShieldConfig,
        wrapper_path: Path,
        *,
        detected_country: str | None = None,
    ) -> None:
        """Apply wrapper & env settings strictly to Claude Code, never to VS Code."""
        env_vars = build_proxy_env_vars(config, detected_country=detected_country)

        # 1. Patch VS Code User settings.json (preserve all unrelated settings)
        _ensure_backup(self.vscode_settings_path)
        vscode_data = load_jsonc_object(self.vscode_settings_path)
        vscode_data[WRAPPER_SETTING_KEY] = str(wrapper_path)
        vscode_data[ENV_SETTING_KEY] = _merge_vscode_env_list(
            vscode_data.get(ENV_SETTING_KEY),
            env_vars,
        )
        _atomic_write_json(self.vscode_settings_path, vscode_data)

        # 2. Patch ~/.claude/settings.json env block (preserve permissions/hooks/etc.)
        _ensure_backup(self.claude_settings_path)
        claude_data = load_jsonc_object(self.claude_settings_path)
        existing_env = claude_data.get("env")
        merged_env: dict[str, Any] = dict(existing_env) if isinstance(existing_env, dict) else {}
        for key in MANAGED_ENV_KEYS:
            merged_env.pop(key, None)
        merged_env.update(env_vars)
        claude_data["env"] = merged_env
        _atomic_write_json(self.claude_settings_path, claude_data)

    def restore(self) -> None:
        """Restore original settings from backup or cleanly strip managed keys."""
        self._restore_vscode_settings()
        self._restore_claude_settings()

    def _restore_vscode_settings(self) -> None:
        backup = _backup_path(self.vscode_settings_path)
        if backup.is_file():
            shutil.copy2(backup, self.vscode_settings_path)
            backup.unlink(missing_ok=True)
            return

        if not self.vscode_settings_path.is_file():
            return
        data = load_jsonc_object(self.vscode_settings_path)
        data.pop(WRAPPER_SETTING_KEY, None)
        if isinstance(data.get(ENV_SETTING_KEY), list):
            remaining = [
                entry
                for entry in data[ENV_SETTING_KEY]
                if isinstance(entry, dict) and entry.get("name") not in MANAGED_ENV_KEYS
            ]
            if remaining:
                data[ENV_SETTING_KEY] = remaining
            else:
                data.pop(ENV_SETTING_KEY, None)
        _atomic_write_json(self.vscode_settings_path, data)

    def _restore_claude_settings(self) -> None:
        backup = _backup_path(self.claude_settings_path)
        if backup.is_file():
            shutil.copy2(backup, self.claude_settings_path)
            backup.unlink(missing_ok=True)
            return

        if not self.claude_settings_path.is_file():
            return
        data = load_jsonc_object(self.claude_settings_path)
        if isinstance(data.get("env"), dict):
            for key in MANAGED_ENV_KEYS:
                data["env"].pop(key, None)
            if not data["env"]:
                data.pop("env", None)
        _atomic_write_json(self.claude_settings_path, data)

    def verify(
        self,
        config: ShieldConfig,
        *,
        expected_wrapper: Path | None = None,
    ) -> list[CheckResult]:
        """Verify surgical VS Code isolation settings are intact."""
        checks: list[CheckResult] = []
        expected_proxy = config.proxy.url

        if not self.vscode_settings_path.is_file():
            checks.append(
                CheckResult(
                    name="vscode_settings",
                    passed=False,
                    detail=f"VS Code settings.json not found at {self.vscode_settings_path}",
                )
            )
        else:
            try:
                vdata = load_jsonc_object(self.vscode_settings_path)
                wrapper_val = vdata.get(WRAPPER_SETTING_KEY)
                wrapper_ok = isinstance(wrapper_val, str) and bool(wrapper_val)
                if expected_wrapper is not None:
                    wrapper_ok = wrapper_val == str(expected_wrapper)
                checks.append(
                    CheckResult(
                        name="vscode_claude_wrapper",
                        passed=wrapper_ok,
                        detail=f"{WRAPPER_SETTING_KEY}={wrapper_val!r}",
                    )
                )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                checks.append(
                    CheckResult(
                        name="vscode_claude_wrapper",
                        passed=False,
                        detail=f"Failed to parse {self.vscode_settings_path}: {exc}",
                    )
                )

        if not self.claude_settings_path.is_file():
            checks.append(
                CheckResult(
                    name="claude_code_settings",
                    passed=False,
                    detail=f"Claude settings not found at {self.claude_settings_path}",
                )
            )
        else:
            try:
                cdata = load_jsonc_object(self.claude_settings_path)
                env_block = cdata.get("env")
                proxy_ok = (
                    isinstance(env_block, dict)
                    and env_block.get("HTTPS_PROXY") == expected_proxy
                    and env_block.get("HTTP_PROXY") == expected_proxy
                )
                checks.append(
                    CheckResult(
                        name="claude_code_env",
                        passed=proxy_ok,
                        detail=(
                            f"HTTPS_PROXY={env_block.get('HTTPS_PROXY')!r}"
                            if isinstance(env_block, dict)
                            else "Missing env block"
                        ),
                    )
                )
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                checks.append(
                    CheckResult(
                        name="claude_code_env",
                        passed=False,
                        detail=f"Failed to parse {self.claude_settings_path}: {exc}",
                    )
                )

        return checks
