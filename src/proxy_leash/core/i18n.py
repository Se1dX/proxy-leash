"""Lightweight RU/EN localization engine for GUI, TUI, and notifications."""

from __future__ import annotations

import locale
from typing import Final

SUPPORTED_LANGUAGES: Final[tuple[str, ...]] = ("en", "ru")

TRANSLATIONS: Final[dict[str, dict[str, str]]] = {
    "en": {
        "app_subtitle": "Zero-Trust Proxy Enforcer | Kernel Kill-Switch | 24/7 Watchdog",
        "status_ready": "Ready",
        "status_working": "Working...",
        "status_done": "Done",
        "status_error": "Error",
        "badge_admin": "Administrator",
        "badge_standard_user": "Standard User",
        "btn_elevate": "Restart as Admin",
        "label_language": "Language:",
        "section_targets": "Protected Targets",
        "chk_claude_desktop": "Claude Desktop",
        "chk_vscode_ext": "VS Code Claude Code (surgical, IDE stays direct)",
        "chk_auto_install_claude": "Auto-install missing Claude Desktop via proxy",
        "section_network": "Proxy & Geo-Fencing",
        "label_proxy": "Proxy:",
        "label_region": "Exit Region:",
        "section_logs": "Diagnostics & Activity Log",
        "btn_copy_log": "Copy Log",
        "log_copied": "Copied!",
        "menu_copy": "Copy",
        "menu_select_all": "Select All",
        "prompt_elevate_msg": (
            "Administrator rights are required for this action. "
            "Restart Proxy Leash as Administrator now?"
        ),
        "alert_direct_launch_title": "Proxy Leash: Direct Launch Blocked",
        "alert_direct_launch_msg": (
            "Claude Desktop was launched without proxy protection and was terminated. "
            "Use the protected Claude shortcut."
        ),
        "alert_proxy_down_title": "Proxy Leash: Kill-Switch Triggered",
        "alert_proxy_down_msg": (
            "Proxy tunnel {endpoint} is unreachable. "
            "Protected Claude processes were terminated to prevent leaks."
        ),
        "alert_geo_title": "Proxy Leash: Geo-Fencing Kill-Switch",
        "alert_geo_msg": "Protected Claude processes were terminated: {reason}.",
        "tray_open_gui": "Open Proxy Leash",
        "tray_launch_claude": "Launch Protected Claude",
        "tray_status_ok": "Status: Protected ({country})",
        "tray_status_paused": "Status: Paused",
        "tray_status_down": "Status: Proxy/Region Alert",
        "tray_exit": "Exit Tray Monitor",
        "btn_install": "1. Install / Apply",
        "btn_update": "2. Safe Update",
        "btn_health": "3. Health Check",
        "btn_toggle": "4. Pause / Resume",
        "btn_uninstall": "5. Uninstall",
        "confirm_uninstall_title": "Confirm Uninstall",
        "confirm_uninstall_msg": (
            "Remove all firewall rules, background services, and restore original backups?"
        ),
        "warn_need_admin": (
            "Administrator privileges are required to modify Windows Firewall and "
            "Task Scheduler. Click 'Restart as Admin' in the top bar."
        ),
        "log_detected_claude": "Detected Claude Desktop: {status}",
        "log_not_installed": "Not installed",
        "log_detected_proxy": "Auto-detected proxy: {client} ({url})",
        "log_no_proxy": "No active Happ/v2ray proxy detected (default: 127.0.0.1:10809)",
        "log_bundle_hint": "Region preset BUNDLE = {bundle}",
        "op_applying": "Applying protection",
        "op_updating": "Updating via proxy",
        "op_health": "Running diagnostics",
        "op_toggle": "Toggling firewall",
        "op_uninstall": "Uninstalling",
        "state_protected": "PROTECTED (OK)",
        "state_attention": "ATTENTION REQUIRED",
        "state_paused": "PAUSED",
        "state_resumed": "RESUMED",
        "tui_menu_title": "Main Menu:",
        "tui_opt_1": "  [1] Install / Change protection settings",
        "tui_opt_2": "  [2] Safely update or install apps via proxy",
        "tui_opt_3": "  [3] Diagnostics & Health Check",
        "tui_opt_4": "  [4] Pause / Resume firewall protection",
        "tui_opt_5": "  [5] Full uninstall & restore factory settings",
        "tui_opt_lang": "  [L] Switch language (EN / RU)",
        "tui_opt_0": "  [0] Exit",
        "tui_select_action": "Select action",
        "tui_step1_title": "=== 1. Install / Configure Protection ===",
        "tui_step2_title": "=== 2. Safe Update / Install via Proxy ===",
        "tui_select_targets": "Select protection targets:",
        "tui_target_1": "  [1] Both Claude Desktop + VS Code Claude Code (recommended)",
        "tui_target_2": "  [2] Claude Desktop only",
        "tui_target_3": "  [3] VS Code Claude Code extension only",
        "tui_prompt_target": "Target mode",
        "tui_prompt_host": "Proxy IP / host",
        "tui_prompt_port": "Proxy port",
        "tui_prompt_proto": "Proxy protocol",
        "tui_prompt_geo": "Allowed region policy",
        "tui_prompt_update_claude": "Update/install Claude Desktop via proxy?",
        "tui_prompt_update_vscode": "Update VS Code via proxy?",
        "tui_prompt_install_missing": (
            "Automatically install Claude Desktop strictly through proxy now?"
        ),
        "tui_prompt_update_existing": (
            "Update Claude Desktop through proxy before applying protection?"
        ),
        "tui_nothing_selected": "Nothing selected.",
        "tui_fw_now": "Firewall protection is now {state}.",
        "tui_lang_switched": "Interface language switched to: {lang}",
    },
    "ru": {
        "app_subtitle": "Zero-Trust прокси-защита | Ядерный Kill-Switch | Сторож 24/7",
        "status_ready": "Готово",
        "status_working": "Выполняется...",
        "status_done": "Выполнено",
        "status_error": "Ошибка",
        "badge_admin": "Администратор",
        "badge_standard_user": "Обычный пользователь",
        "btn_elevate": "Запустить от Админа",
        "label_language": "Язык:",
        "section_targets": "Защищаемые цели",
        "chk_claude_desktop": "Claude Desktop",
        "chk_vscode_ext": "Расширение Claude Code в VS Code (сам VS Code напрямую)",
        "chk_auto_install_claude": "Автоустановка Claude Desktop через прокси, если не найден",
        "section_network": "Прокси-туннель и Geo-Fencing",
        "label_proxy": "Прокси:",
        "label_region": "Регион:",
        "section_logs": "Диагностика и журнал событий",
        "btn_copy_log": "Копировать лог",
        "log_copied": "Скопировано!",
        "menu_copy": "Копировать",
        "menu_select_all": "Выделить всё",
        "prompt_elevate_msg": (
            "Для этого действия нужны права Администратора. "
            "Перезапустить Proxy Leash от имени Администратора?"
        ),
        "alert_direct_launch_title": "Proxy Leash: Прямой запуск заблокирован",
        "alert_direct_launch_msg": (
            "Claude Desktop был запущен без защиты прокси и принудительно закрыт. "
            "Используйте защищённый ярлык Claude."
        ),
        "alert_proxy_down_title": "Proxy Leash: Сработал Kill-Switch",
        "alert_proxy_down_msg": (
            "Прокси-туннель {endpoint} недоступен. "
            "Процессы Claude остановлены для предотвращения утечки трафика."
        ),
        "alert_geo_title": "Proxy Leash: Нарушение региона (Kill-Switch)",
        "alert_geo_msg": "Процессы Claude остановлены: {reason}.",
        "tray_open_gui": "Открыть Proxy Leash",
        "tray_launch_claude": "Запустить защищённый Claude",
        "tray_status_ok": "Статус: Защита активна ({country})",
        "tray_status_paused": "Статус: На паузе",
        "tray_status_down": "Статус: Сбой прокси / региона",
        "tray_exit": "Выйти из трея",
        "btn_install": "1. Установить / Применить",
        "btn_update": "2. Обновить через прокси",
        "btn_health": "3. Диагностика",
        "btn_toggle": "4. Пауза / Старт",
        "btn_uninstall": "5. Удалить защиту",
        "confirm_uninstall_title": "Подтверждение удаления",
        "confirm_uninstall_msg": (
            "Удалить все правила фаервола, фоновые службы и восстановить исходные бэкапы?"
        ),
        "warn_need_admin": (
            "Для настройки Windows Firewall и Планировщика задач требуются права "
            "Администратора. Нажмите кнопку «Запустить от Админа» в верхней панели."
        ),
        "log_detected_claude": "Найден Claude Desktop: {status}",
        "log_not_installed": "Не установлен",
        "log_detected_proxy": "Автоопределён прокси: {client} ({url})",
        "log_no_proxy": "Активный прокси Happ/v2ray не найден (по умолчанию: 127.0.0.1:10809)",
        "log_bundle_hint": "Набор регионов BUNDLE = {bundle}",
        "op_applying": "Применение защиты",
        "op_updating": "Обновление через прокси",
        "op_health": "Проверка и диагностика",
        "op_toggle": "Переключение фаервола",
        "op_uninstall": "Удаление защиты",
        "state_protected": "ЗАЩИЩЕНО (OK)",
        "state_attention": "ТРЕБУЕТСЯ ВНИМАНИЕ",
        "state_paused": "НА ПАУЗЕ",
        "state_resumed": "АКТИВНА",
        "tui_menu_title": "Главное меню:",
        "tui_opt_1": "  [1] Установить / Изменить настройки защиты",
        "tui_opt_2": "  [2] Безопасно обновить или установить приложения через прокси",
        "tui_opt_3": "  [3] Диагностика и Health Check",
        "tui_opt_4": "  [4] Временная пауза / Возобновление фаервола",
        "tui_opt_5": "  [5] Полное удаление защиты и возврат заводских настроек",
        "tui_opt_lang": "  [L] Сменить язык интерфейса (RU / EN)",
        "tui_opt_0": "  [0] Выход",
        "tui_select_action": "Выберите действие",
        "tui_step1_title": "=== 1. Установка / Настройка защиты ===",
        "tui_step2_title": "=== 2. Безопасное обновление через прокси ===",
        "tui_select_targets": "Выберите защищаемые цели:",
        "tui_target_1": "  [1] Claude Desktop + расширение Claude Code в VS Code (рекомендуется)",
        "tui_target_2": "  [2] Только Claude Desktop",
        "tui_target_3": "  [3] Только расширение Claude Code в VS Code",
        "tui_prompt_target": "Режим защиты",
        "tui_prompt_host": "IP / хост прокси",
        "tui_prompt_port": "Порт прокси",
        "tui_prompt_proto": "Протокол прокси",
        "tui_prompt_geo": "Политика выходного региона",
        "tui_prompt_update_claude": "Обновить или установить Claude Desktop через прокси?",
        "tui_prompt_update_vscode": "Обновить VS Code через прокси?",
        "tui_prompt_install_missing": (
            "Автоматически установить Claude Desktop строго через прокси сейчас?"
        ),
        "tui_prompt_update_existing": (
            "Обновить Claude Desktop через прокси перед применением защиты?"
        ),
        "tui_nothing_selected": "Ничего не выбрано.",
        "tui_fw_now": "Защита фаервола сейчас: {state}.",
        "tui_lang_switched": "Язык интерфейса переключён на: {lang}",
    },
}


def detect_system_language() -> str:
    """Detect preferred UI language ('ru' or 'en') from host OS locale."""
    loc, _ = locale.getlocale()
    if loc and loc.lower().startswith(("ru", "russian")):
        return "ru"
    return "en"


def resolve_language(configured: str | None) -> str:
    """Resolve 'auto' or explicit language code into a supported language."""
    if not configured or configured.strip().lower() == "auto":
        return detect_system_language()
    norm = configured.strip().lower()
    return norm if norm in SUPPORTED_LANGUAGES else "en"


def tr(key: str, lang: str = "en", /, **kwargs: object) -> str:
    """Translate a message key into the target language with safe fallback."""
    table = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
    template = table.get(key, TRANSLATIONS["en"].get(key, key))
    return template.format(**kwargs) if kwargs else template
