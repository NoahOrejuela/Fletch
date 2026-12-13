"""Summarise telemetry: who touched which decoy, how, and what tripped autoscuttle.

Reads one or more JSON-lines files (plain or .gz, so rotated files work). Field values come from attackers, so the
text output escapes control characters (the `lebel_report` tool reads that); the JSON output is for
other programs.
"""
from __future__ import annotations

import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path

from .telemetry import NOT_TOUCHES


def _lines(path: Path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    yield rec


def summarize(paths, *, since: str = "", top: int = 10) -> dict:
    decoys: dict[str, dict] = defaultdict(lambda: {"events": Counter(), "sources": set(), "first": "", "last": ""})
    sources: dict[str, dict] = defaultdict(lambda: {"requests": 0, "decoys": set(), "events": Counter(),
                                                    "first": "", "last": ""})
    uas, hasshes, paths_seen = Counter(), defaultdict(lambda: {"count": 0, "idents": set(), "sources": set()}), Counter()
    scuttles, canary_hits, lifecycle, counted = [], [], [], 0
    total = 0
    for p in paths:
        for rec in _lines(Path(p)):
            ts = str(rec.get("ts", ""))
            if since and ts < since:
                continue
            total += 1
            ev = str(rec.get("event", ""))
            if ev == "count":
                counted += int(rec.get("requests", 0) or 0)
                continue
            if ev in NOT_TOUCHES:
                lifecycle.append({k: rec.get(k) for k in ("ts", "decoy", "event", "reason") if rec.get(k)})
                continue
            name, src = str(rec.get("decoy", "?")), str(rec.get("src", "?"))
            d = decoys[name]
            d["events"][ev] += 1
            d["sources"].add(src)
            d["kind"] = rec.get("kind", "http")
            d["port"] = rec.get("port")
            d["first"] = min(d["first"] or ts, ts)
            d["last"] = max(d["last"], ts)
            s = sources[src]
            s["requests"] += 1
            s["decoys"].add(name)
            s["events"][ev] += 1
            s["first"] = min(s["first"] or ts, ts)
            s["last"] = max(s["last"], ts)
            if ua := rec.get("ua"):
                uas[str(ua)] += 1
            if path := rec.get("path"):
                paths_seen[f"{name} {path}"] += 1
            elif verb := rec.get("verb"):
                paths_seen[f"{name} {verb}"] += 1
            if h := rec.get("hassh"):
                hh = hasshes[str(h)]
                hh["count"] += 1
                hh["idents"].add(str(rec.get("ident", "")))
                hh["sources"].add(src)
            if ev == "autoscuttle":
                scuttles.append({k: rec.get(k) for k in ("ts", "decoy", "src", "reason", "action")})
            if rec.get("canary_seen"):
                canary_hits.append({k: rec.get(k) for k in ("ts", "decoy", "src", "canary_seen", "path", "verb")
                                    if rec.get(k)})
    ranked = sorted(sources.items(), key=lambda kv: (-kv[1]["events"].get("hit", 0), -kv[1]["requests"]))
    return {
        "lines": total,
        "touches": sum(s["requests"] for s in sources.values()) + counted,
        "counted_past_cap": counted,
        "decoys": {n: {"kind": d.get("kind"), "port": d.get("port"), "events": dict(d["events"]),
                       "sources": len(d["sources"]), "first": d["first"], "last": d["last"]}
                   for n, d in sorted(decoys.items())},
        "top_sources": [{"src": src, "requests": s["requests"], "decoys": sorted(s["decoys"]),
                         "events": dict(s["events"]), "first": s["first"], "last": s["last"]}
                        for src, s in ranked[:top]],
        "user_agents": [{"ua": ua, "count": n} for ua, n in uas.most_common(top)],
        "top_paths": [{"what": w, "count": n} for w, n in paths_seen.most_common(top)],
        "hassh": [{"hassh": h, "count": v["count"], "idents": sorted(v["idents"]), "sources": len(v["sources"])}
                  for h, v in sorted(hasshes.items(), key=lambda kv: -kv[1]["count"])][:top],
        "autoscuttles": scuttles[-top * 5:],
        "canary_seen": canary_hits[-top * 5:],
        "lifecycle": lifecycle[-top * 5:],
    }


def _safe(value) -> str:
    text = str(value)
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def format_report(s: dict) -> str:
    out = [f"{s['touches']} touch(es) in {s['lines']} telemetry line(s)"
           + (f" ({s['counted_past_cap']} only counted, past the telemetry cap)" if s["counted_past_cap"] else "")]
    if s["canary_seen"]:
        out.append("\nCANARY IDS SENT TO A DECOY (a planted value was used):")
        for c in s["canary_seen"]:
            out.append(f"  {c.get('ts')}  {_safe(c.get('src'))} -> {c.get('decoy')}  {', '.join(c['canary_seen'])}  "
                       f"{_safe(c.get('path') or c.get('verb') or '')}")
    out.append("\nDecoys:")
    for name, d in s["decoys"].items():
        ev = ", ".join(f"{k} {v}" for k, v in sorted(d["events"].items(), key=lambda kv: -kv[1]))
        out.append(f"  {name:<24} {d['kind'] or '':<5} {d['sources']} source(s)  {ev}  [{d['first']} .. {d['last']}]")
    if not s["decoys"]:
        out.append("  (no touches)")
    if s["top_sources"]:
        out.append("\nTop sources:")
        for t in s["top_sources"]:
            ev = ", ".join(f"{k} {v}" for k, v in t["events"].items())
            out.append(f"  {_safe(t['src']):<40} {t['requests']:>5}  {ev}  decoys: {', '.join(t['decoys'])}")
    if s["autoscuttles"]:
        out.append("\nAutoscuttle:")
        for a in s["autoscuttles"]:
            out.append(f"  {a.get('ts')}  {a.get('decoy')}  {_safe(a.get('src'))}  {a.get('action') or 'shutdown'}: "
                       f"{_safe(a.get('reason'))}")
    if s["hassh"]:
        out.append("\nSSH clients (HASSH):")
        for h in s["hassh"]:
            out.append(f"  {h['hassh']}  x{h['count']}  {h['sources']} source(s)  "
                       f"{'; '.join(_safe(i) for i in h['idents'])[:160]}")
    if s["user_agents"]:
        out.append("\nUser agents:")
        out.extend(f"  {u['count']:>5}  {_safe(u['ua'])[:150]}" for u in s["user_agents"])
    if s["top_paths"]:
        out.append("\nMost requested:")
        out.extend(f"  {p['count']:>5}  {_safe(p['what'])[:150]}" for p in s["top_paths"])
    return "\n".join(out)
