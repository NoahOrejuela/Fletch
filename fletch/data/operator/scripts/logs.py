"""Read-only log access for the starter tools, in plain Python so it works the same on Windows, Linux and macOS.

    logs.py tail LINES FILE
    logs.py search PATTERN FILE LIMIT     (case-insensitive, fixed text, at most LIMIT matching lines)

Replace with your own tooling (a SIEM query, journalctl, Get-WinEvent) as needed."""

import sys
from collections import deque


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "tail":
        lines, path = int(argv[1]), argv[2]
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:  # a stray \r in a value ends no line
            sys.stdout.write("".join(deque(f, maxlen=lines)))
        return 0
    if len(argv) == 4 and argv[0] == "search":
        pattern, path, limit = argv[1].lower(), argv[2], int(argv[3])
        found = 0
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if pattern in line.lower():
                    found += 1
                    if found <= limit:
                        sys.stdout.write(line if line.endswith("\n") else line + "\n")
        if found > limit:  # said in these words: a pursuit reads the number to notice new lines past the limit
            print(f"note: {found} lines match; the first {limit} are shown")
        if not found:
            print("no matching lines")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except FileNotFoundError as exc:
        print(f"no such file: {exc.filename}")
        sys.exit(1)
