"""Allow running the scanner with `python -m portscanner`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
