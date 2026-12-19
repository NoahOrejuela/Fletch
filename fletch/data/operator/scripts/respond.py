"""Stand-in response tools: they print what they would do and change nothing on any system. Replace them with calls
to your firewall and EDR.

So that the check commands answer the way real ones would (for tests, rehearsals and the verify step), the examples
remember what they "did" in a small state file next to this script. The state is the examples' own; nothing reads it
but these commands.

    block H A / unblock H A          outbound traffic from host H to address A
    block-in H A / unblock-in H A    inbound traffic to host H from address A
    isolate H / release H            host H from the network
    check-blocked H A out|in         prints "state: blocked" or "state: open"
    check-isolated H                 prints "state: isolated" or "state: connected"
    triage H                         prints what a triage collection would gather (processes, connections, logins)
"""

import json
import os
import sys
from pathlib import Path

STATE = Path(__file__).with_name(".respond-state.json")


def load() -> dict:
    try:
        data = json.loads(STATE.read_text(encoding="utf-8"))
        return {"blocked": list(data.get("blocked", [])), "isolated": list(data.get("isolated", []))}
    except (OSError, ValueError):
        return {"blocked": [], "isolated": []}


def save(state: dict) -> None:
    tmp = STATE.with_name(f".{STATE.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, STATE)


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: respond.py ACTION ...", file=sys.stderr)
        return 2
    action, *target = argv
    state = load()
    rules = {"block": ("out", True), "unblock": ("out", False), "block-in": ("in", True), "unblock-in": ("in", False)}
    if action in rules and len(target) == 2:
        direction, on = rules[action]
        rule = [direction, target[0].lower(), target[1]]
        state["blocked"] = [r for r in state["blocked"] if r != rule] + ([rule] if on else [])
        save(state)
    elif action in ("isolate", "release") and len(target) == 1:
        host = target[0].lower()
        state["isolated"] = [h for h in state["isolated"] if h != host] + ([host] if action == "isolate" else [])
        save(state)
    elif action == "check-blocked" and len(target) == 3:
        rule = [target[2], target[0].lower(), target[1]]
        print("state: blocked" if rule in state["blocked"] else "state: open")
        return 0
    elif action == "triage" and len(target) == 1:
        print(f"[example tool] triage of {target[0]}: would collect the process tree, open connections, logged-in "
              "users, recent logins and persistence locations, and hash each file collected. Wire this to your EDR.")
        return 0
    elif action == "check-isolated" and len(target) == 1:
        print("state: isolated" if target[0].lower() in state["isolated"] else "state: connected")
        return 0
    print(f"[example tool] would {action} {' '.join(target)}; no change made. Wire this to your own tooling.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
