"""PyInstaller & CLI entry point for cursor.me."""

from __future__ import annotations

import sys

from cursor_me.app import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
