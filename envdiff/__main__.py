"""Allow running envdiff with `python3 -m envdiff`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
