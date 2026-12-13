"""Entry point for the Lebel tools in tools.toml. Lebel itself is part of the fletch package (fletch/lebel/); this
file exists because a tool may run only a script inside the operator folder. It runs under the same Python as Fletch."""

import sys

try:
    from fletch.lebel.cli import main
except ImportError:
    sys.exit("lebel: the fletch package is not importable from this Python; install Fletch (pip install -e .)")

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main())
