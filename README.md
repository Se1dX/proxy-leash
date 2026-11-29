# Proxy Leash

**English** | [Русский](README.ru.md)

Cross-platform Enterprise security utility (**Zero-Trust Proxy Enforcer**, **Kernel-Level Kill-Switch**, **24/7 Watchdog**, and **Safe Proxy Updater**) for **Claude Desktop** and the **Claude Code** VS Code extension.

Guarantees **0% direct internet and DNS packet leaks** outside your local proxy tunnel (**Happ**, **v2rayN / v2rayA**, or custom HTTP/SOCKS5 proxies) in corporate networks — while leaving VS Code itself, `git`, integrated terminals, and internal corporate services completely direct.

## Key Capabilities

- **Surgical VS Code Isolation:** Only the Claude Code extension subprocess is routed through the proxy and kernel kill-switch (`claudeCode.claudeProcessWrapper` + `claudeCode.environmentVariables` + `~/.claude/settings.json`). VS Code itself works directly without `NO_PROXY` workarounds.
- **Kernel-Level Kill-Switch:**
  - **Linux (RED OS 8 / KDE Plasma):** Group `proxyonly` + dedicated `PROXY_LEASH_OUT` chain in `iptables`/`ip6tables` + explicit local DNS block (`lo` port 53/5353/5355) + `systemd` boot restore and `systemd.path` `.desktop` self-healing (zero interference with `plasmashell` or KDE configs).
  - **Windows 10/11:** `netsh advfirewall` outbound block rules for every `*.exe` inside dynamic MSIX (`AppModel` registry + multi-drive scan), Squirrel, and `.vscode/extensions/anthropic.claude-code*`, blocking all non-loopback IPv4 and external IPv6 + Task Scheduler auto-healing + OneDrive-aware clean `Claude.lnk`.
- **24/7 Watchdog & Anti-Bypass:** Single-instance kernel lock (`fcntl` / WinAPI `Mutex`), 250ms proxy liveness check, cascade Geo-IP enforcement (`1.1.1.1/cdn-cgi/trace`, `cloudflare.com/cdn-cgi/trace`, `api.country.is`), immediate process-tree termination on tunnel drop or region mismatch (never closing the VS Code IDE window), and direct launch blocking.
- **Proxy Auto-Detection:** Built-in support for **Happ** (prefers auth-free HTTP `10809` over SOCKS5 `10808`), **v2rayN / v2rayA / xray**, and an extensible provider registry.
- **Safe Proxy Updater:** Installs or upgrades Claude Desktop (`dnf --setopt=proxy=` / `winget --proxy`) strictly after verifying proxy + Geo-Fencing, then automatically re-binds protection.
- **Bilingual UI (EN / RU):** Instant language switching in both Windows GUI and Linux TUI.

## Download & Quick Start

Download the latest standalone binary from **[GitHub Releases](../../releases)** (no Python installation required):

- **Windows 10/11:** Download `proxy-leash-windows-x64.exe` and double-click it to open the native GUI (use the **Restart as Admin** button in the top bar for firewall setup).
- **Linux (RED OS 8):** Download `proxy-leash-linux-x64`, make it executable, and run:
  ```bash
  chmod +x proxy-leash-linux-x64
  sudo ./proxy-leash-linux-x64
  ```
  It automatically installs itself to `/usr/bin/proxy-leash`, so afterwards simply run `sudo proxy-leash`.

### CLI Flags

```bash
proxy-leash --install --targets desktop,vscode --proxy http://127.0.0.1:10809 --geo GB
proxy-leash --update
proxy-leash --status
proxy-leash --toggle
proxy-leash --uninstall
```

## Building from Source

```bash
uv python install 3.12
uv sync

# Windows (.exe, windowless GUI)
uv run pyinstaller --clean --noconfirm packaging/windows/proxy-leash.spec

# Linux (RED OS 8 / RHEL 8 glibc via Docker)
docker build -f packaging/linux/Dockerfile.redos8 -t proxy-leash-builder .
```

## Documentation

- [Русская документация](README.ru.md)
- [Architecture Overview](docs/architecture.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)

## License

MIT — see [LICENSE](LICENSE).
