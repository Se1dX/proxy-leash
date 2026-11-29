# Proxy Leash Architecture

## Modular Ports & Adapters Layout

```text
src/proxy_leash/
├── __main__.py             # Single-binary entrypoint
├── constants.py            # Platform paths, presets, timezone map
├── core/                   # 100% cross-platform domain logic
│   ├── config.py           # Strict schema validation + atomic writes
│   ├── models.py           # Configuration & diagnostic dataclasses
│   ├── interfaces.py       # Abstract OS driver contracts (Ports)
│   ├── proxy.py            # Extensible Happ / v2ray auto-detection
│   ├── geoip.py            # Cascade Geo-IP & fail-closed Geo-Fencing
│   ├── env_sync.py         # Chromium DNS/WebRTC flags, TZ, locale, Singleton*
│   ├── vscode_isolation.py # JSONC-safe surgical VS Code Claude Code isolation
│   ├── watchdog.py         # 24/7 Watchdog (two-phase psutil scan, tree kill)
│   └── orchestrator.py     # 5 management workflows + internal launch modes
├── platforms/
│   ├── factory.py          # OS driver bundle selection
│   ├── linux/              # RED OS 8 / KDE Plasma (iptables, dnf, systemd)
│   ├── windows/            # Windows 10/11 (WFP netsh, AppModel MSIX, winget)
│   └── macos/              # Future pf + launchd driver hook
└── ui/
    ├── cli.py              # Public flags + hidden internal modes
    ├── tui_linux.py        # Interactive Rich TUI wizard
    └── gui_windows.py      # Native CustomTkinter GUI window
```

## Surgical VS Code Isolation

VS Code itself runs directly without global proxy settings so integrated terminals, `git`, corporate GitLab, and other extensions keep working natively. Only the `anthropic.claude-code` extension process is isolated via:

- `claudeCode.claudeProcessWrapper` -> lightweight IPC-safe shim (`vscode-claude-wrapper.sh` / `.cmd`)
- `claudeCode.environmentVariables` + `~/.claude/settings.json` (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `TZ`)
- Kernel firewall rules scoped strictly to group `proxyonly` (Linux) or extension `*.exe` binaries (Windows)
