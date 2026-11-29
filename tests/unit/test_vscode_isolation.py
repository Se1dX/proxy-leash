"""Unit tests for surgical VS Code Claude Code isolation."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from proxy_leash.core.models import ProxyConfig, ProxyProtocol, ShieldConfig
from proxy_leash.core.vscode_isolation import (
    ENV_SETTING_KEY,
    WRAPPER_SETTING_KEY,
    VSCodeIsolationManager,
    load_jsonc_object,
    strip_jsonc,
)

if TYPE_CHECKING:
    from pathlib import Path


def test_strip_jsonc_preserves_urls_and_removes_comments_and_trailing_commas() -> None:
    raw = """
    {
      // Leading comment
      "editor.fontSize": 14,
      /* Multi-line
         comment */
      "custom.url": "https://gitlab.corp.local/api // not a comment",
      "list": [1, 2,],
    }
    """
    parsed = json.loads(strip_jsonc(raw))
    assert parsed["editor.fontSize"] == 14
    assert parsed["custom.url"] == "https://gitlab.corp.local/api // not a comment"
    assert parsed["list"] == [1, 2]


def test_vscode_isolation_apply_and_restore_preserves_direct_vscode(tmp_path: Path) -> None:
    vscode_settings = tmp_path / ".config" / "Code" / "User" / "settings.json"
    vscode_settings.parent.mkdir(parents=True)
    original_vscode = """{
  // Corporate GitLab & direct editor settings
  "editor.tabSize": 4,
  "claudeCode.environmentVariables": [
    {"name": "CUSTOM_FLAG", "value": "keep-me"}
  ],
}
"""
    vscode_settings.write_text(original_vscode, encoding="utf-8")

    claude_settings = tmp_path / ".claude" / "settings.json"
    claude_settings.parent.mkdir(parents=True)
    claude_settings.write_text(
        json.dumps({"permissions": {"allow": ["Read"]}, "env": {"USER_VAR": "1"}}),
        encoding="utf-8",
    )

    wrapper = tmp_path / "wrapper.sh"
    cfg = ShieldConfig(
        proxy=ProxyConfig(protocol=ProxyProtocol.HTTP, host="127.0.0.1", port=10809),
    )

    manager = VSCodeIsolationManager(
        tmp_path,
        vscode_settings_path=vscode_settings,
        claude_settings_path=claude_settings,
    )
    manager.apply(cfg, wrapper, detected_country="GB")

    vdata = load_jsonc_object(vscode_settings)
    assert vdata["editor.tabSize"] == 4
    assert "http.proxy" not in vdata
    assert vdata[WRAPPER_SETTING_KEY] == str(wrapper)

    env_map = {item["name"]: item["value"] for item in vdata[ENV_SETTING_KEY]}
    assert env_map["CUSTOM_FLAG"] == "keep-me"
    assert env_map["HTTPS_PROXY"] == "http://127.0.0.1:10809"
    assert env_map["TZ"] == "Europe/London"

    cdata = load_jsonc_object(claude_settings)
    assert cdata["permissions"] == {"allow": ["Read"]}
    assert cdata["env"]["USER_VAR"] == "1"
    assert cdata["env"]["HTTPS_PROXY"] == "http://127.0.0.1:10809"

    checks = manager.verify(cfg, expected_wrapper=wrapper)
    assert all(check.passed for check in checks)

    # Restore must bring back original JSONC byte-for-byte from backup
    manager.restore()
    assert vscode_settings.read_text(encoding="utf-8") == original_vscode
    restored_claude = load_jsonc_object(claude_settings)
    assert "HTTPS_PROXY" not in restored_claude["env"]
    assert restored_claude["env"]["USER_VAR"] == "1"


def test_restore_without_backup_strips_only_managed_keys(tmp_path: Path) -> None:
    vscode_settings = tmp_path / "settings.json"
    claude_settings = tmp_path / "claude_settings.json"
    manager = VSCodeIsolationManager(
        tmp_path,
        vscode_settings_path=vscode_settings,
        claude_settings_path=claude_settings,
    )
    cfg = ShieldConfig()
    manager.apply(cfg, tmp_path / "wrapper.cmd", detected_country="GB")

    # Simulate missing backups
    for bak in tmp_path.glob("*.proxy-leash.bak"):
        bak.unlink()

    manager.restore()
    vdata = load_jsonc_object(vscode_settings)
    assert WRAPPER_SETTING_KEY not in vdata
    assert ENV_SETTING_KEY not in vdata
    cdata = load_jsonc_object(claude_settings)
    assert "env" not in cdata


def test_load_jsonc_object_handles_utf8_bom(tmp_path: Path) -> None:
    bom_file = tmp_path / "settings.json"
    bom_file.write_bytes(b'\xef\xbb\xbf{\n  // Windows BOM file\n  "editor.fontSize": 15,\n}\n')
    parsed = load_jsonc_object(bom_file)
    assert parsed["editor.fontSize"] == 15
