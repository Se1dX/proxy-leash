# Contributing to Proxy Leash

Contributions are welcome — especially new proxy client detectors, macOS (`pf` + `launchd`) support, and additional target profiles.

## Development Setup

```bash
uv python install 3.12
uv sync
uv run pre-commit install
```

Run quality checks before pushing:

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy src
uv run pytest
```

## Extending Proxy Leash

- **Add a new proxy client** (e.g., Nekoray, Hiddify, Clash): subclass `StandardProxyProvider` in `src/proxy_leash/core/proxy.py` and register it in `ProxyRegistry`.
- **Add macOS support:** implement the `core/interfaces.py` drivers under `src/proxy_leash/platforms/macos/` (`pf` firewall + `launchd` agents) and wire `create_macos_bundle()`.

## Commit Style

This repository uses [Conventional Commits](https://www.conventionalcommits.org/):
`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`, `ci:`.
