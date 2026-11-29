"""Single entrypoint for Proxy Leash."""

from __future__ import annotations

import sys

from proxy_leash.ui.cli import run_cli


def main(argv: list[str] | None = None) -> int:
    """Run the Proxy Leash single-binary entrypoint."""
    return run_cli(argv if argv is not None else sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
