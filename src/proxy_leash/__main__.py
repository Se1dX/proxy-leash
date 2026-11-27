"""Single entrypoint for Proxy Leash."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    """Run the Proxy Leash entrypoint."""
    _ = argv if argv is not None else sys.argv[1:]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
