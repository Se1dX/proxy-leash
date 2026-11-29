# Proxy Leash

[English](README.md) | **Русский**

Кроссплатформенный инструмент информационной безопасности уровня Enterprise (**Zero-Trust Proxy Enforcer**, **Ядерный Kill-Switch**, **Сторож 24/7** и **Безопасный обновлятор**) для **Claude Desktop** и расширения **Claude Code** внутри VS Code.

Гарантирует **0% утечек сетевых пакетов и DNS** мимо локального прокси-туннеля (**Happ**, **v2rayN / v2rayA** или любой кастомный HTTP/SOCKS5 прокси) в корпоративной сети — при этом **сам VS Code**, встроенный терминал, `git`, внутренний GitLab и другие расширения продолжают работать напрямую без костылей с `NO_PROXY`.

## Ключевые возможности

- **Точечная изоляция VS Code:** под прокси и блокировку фаервола помещается исключительно процесс расширения `anthropic.claude-code` (`claudeCode.claudeProcessWrapper` + `claudeCode.environmentVariables` + `~/.claude/settings.json`). Сам VS Code работает напрямую.
- **Ядерный Kill-Switch:**
  - **Linux (РЕД ОС 8 / KDE Plasma):** группа `proxyonly` + отдельная цепочка `PROXY_LEASH_OUT` в `iptables`/`ip6tables` + жёсткая блокировка локального DNS (`lo` порт 53/5353/5355) + восстановление правил при старте через `systemd` и автопочинка `.desktop` через `systemd.path` (строго без перезапуска `plasmashell` и правок настроек KDE).
  - **Windows 10/11:** исходящие блокирующие правила `netsh advfirewall` для **всех `*.exe`** внутри динамического MSIX (`AppModel` + мультидисковый скан), Squirrel и `.vscode\extensions\anthropic.claude-code*`, блокирующие все не-loopback IPv4 и весь внешний IPv6 + Планировщик задач (`ONLOGON`) + чистый `Claude.lnk` на реальном Рабочем столе (включая OneDrive).
- **Сторож 24/7 и Anti-Bypass:** ядерная блокировка единого экземпляра (`fcntl` / WinAPI `Mutex`), проверка порта прокси каждые 250 мс, каскадный Geo-IP (`1.1.1.1/cdn-cgi/trace`, `cloudflare.com/cdn-cgi/trace`, `api.country.is`), мгновенное уничтожение всего дерева процессов (включая `cowork-svc.exe`) без закрытия окна VS Code и перехват прямых запусков без `--proxy-server=`.
- **Автодетект прокси:** встроенная поддержка **Happ** (приоритет безпарольного HTTP `10809` вместо SOCKS5 `10808`), **v2rayN / v2rayA / xray** и расширяемый реестр для других клиентов.
- **Безопасная установка и обновление:** ставит и обновляет Claude Desktop (`dnf --setopt=proxy=` / `winget --proxy`) строго после проверки прокси и разрешённой страны, а затем автоматически перепривязывает защиту.
- **Двуязычный интерфейс (RU / EN):** мгновенное переключение языка прямо в GUI Windows и TUI Linux.

## Скачивание и быстрый старт

Скачайте готовый автономный бинарник из раздела **[GitHub Releases](../../releases)** (Python устанавливать не требуется):

- **Windows 10/11:** скачайте `proxy-leash-windows-x64.exe` и запустите двойным кликом — откроется нативное окно GUI (для настройки фаервола нажмите кнопку **«Запустить от Админа»** в верхней панели).
- **Linux (РЕД ОС 8):** скачайте `proxy-leash-linux-x64`, дайте права на запуск и выполните:
  ```bash
  chmod +x proxy-leash-linux-x64
  sudo ./proxy-leash-linux-x64
  ```
  Утилита сама скопируется в `/usr/bin/proxy-leash`, после чего достаточно вызывать `sudo proxy-leash` из любой папки.

### Флаги CLI

```bash
proxy-leash --install --targets desktop,vscode --proxy http://127.0.0.1:10809 --geo GB
proxy-leash --update
proxy-leash --status
proxy-leash --toggle
proxy-leash --uninstall
```

## Сборка из исходников

```bash
uv python install 3.12
uv sync

# Windows (.exe, нативное GUI-окно без чёрной консоли)
uv run pyinstaller --clean --noconfirm packaging/windows/proxy-leash.spec

# Linux (совместимый glibc под РЕД ОС 8 / RHEL 8 через Docker)
docker build -f packaging/linux/Dockerfile.redos8 -t proxy-leash-builder .
```

## Документация

- [English Documentation](README.md)
- [Архитектура проекта](docs/architecture.md)
- [Политика безопасности](SECURITY.md)
- [Руководство контрибьютора](CONTRIBUTING.md)

## Лицензия

MIT — подробнее в [LICENSE](LICENSE).
