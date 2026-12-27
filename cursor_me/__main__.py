"""Module entrypoint for `python -m cursor.me`."""

import sys

from .app import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
