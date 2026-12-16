"""Allow running via `python -m aicode`."""

from aicode.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
