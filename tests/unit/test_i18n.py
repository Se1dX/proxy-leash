"""Unit tests for RU/EN localization catalog parity and resolution."""

from __future__ import annotations

from proxy_leash.core.i18n import SUPPORTED_LANGUAGES, TRANSLATIONS, resolve_language, tr


def test_en_and_ru_catalogs_have_identical_keys() -> None:
    en_keys = set(TRANSLATIONS["en"].keys())
    ru_keys = set(TRANSLATIONS["ru"].keys())
    assert en_keys == ru_keys
    assert set(SUPPORTED_LANGUAGES) == {"en", "ru"}


def test_resolve_language_and_translation_formatting() -> None:
    assert resolve_language("ru") == "ru"
    assert resolve_language("EN") == "en"
    assert resolve_language("unknown") == "en"

    msg_en = tr("log_detected_proxy", "en", client="happ", url="http://127.0.0.1:10809")
    msg_ru = tr("log_detected_proxy", "ru", client="happ", url="http://127.0.0.1:10809")
    assert "happ" in msg_en
    assert "10809" in msg_ru
