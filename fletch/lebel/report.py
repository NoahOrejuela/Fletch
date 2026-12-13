"""Summarise telemetry: who touched which decoy, how, and what tripped autoscuttle; which bait came back and from
where; which clients disguised themselves; the rhythm of each busy source; indicators found in payloads; framework
matches; TLS (JA4), HTTP (header order) and SSH (HASSH) client fingerprints; and whether the telemetry chain holds.

Reads one or more JSON-lines files (plain or .gz, so rotated files work), oldest first. Field values come from
attackers, so the text output escapes control characters (the `lebel_report` tool reads that); the JSON output is
for other programs.
"""
from __future__ import annotations

import datetime
import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path

from .forensics import cadence
from .telemetry import NOT_TOUCHES, verify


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


def _epoch(ts: str) -> float | None:
    try:
        return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def summarize(paths, *, since: str = "", top: int = 10) -> dict:
    decoys: dict[str, dict] = defaultdict(lambda: {"events": Counter(), "sources": set(), "first": "", "last": ""})
    sources: dict[str, dict] = defaultdict(lambda: {"requests": 0, "decoys": set(), "events": Counter(),
                                                    "first": "", "last": ""})
    uas, hasshes, paths_seen = Counter(), defaultdict(lambda: {"count": 0, "idents": set(), "sources": set()}), Counter()
    scuttles, canary_hits, lifecycle, counted = [], [], [], 0
    total = 0
    times: dict[str, list[float]] = defaultdict(list)
    http_clients: dict[str, dict] = {}
    ja4s: dict[str, dict] = {}
    disguised, forwarded = [], []
    indicators: dict[tuple[str, str], dict] = {}
    frameworks: dict[str, dict] = {}
    tcp: dict[str, dict] = defaultdict(lambda: {"rtt": [], "os": Counter()})
    sessions = {"connections": 0, "connect_only": 0, "bytes_in": 0}
    traces: dict[str, str] = {}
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
            if ev == "up" and isinstance(rec.get("traces"), dict):
                traces.update({str(k): f"{rec.get('decoy')}: {v}" for k, v in rec["traces"].items()})
            if ev in NOT_TOUCHES:
                lifecycle.append({k: rec.get(k) for k in ("ts", "decoy", "event", "reason") if rec.get(k)})
                continue
            src = str(rec.get("src", "?"))
            if isinstance(t := rec.get("tcp"), dict):
                if isinstance(t.get("rtt_ms"), (int, float)):
                    tcp[src]["rtt"].append(float(t["rtt_ms"]))
                if t.get("os_hint"):
                    tcp[src]["os"][str(t["os_hint"])] += 1
            if ev == "session":
                sessions["connections"] += 1
                sessions["bytes_in"] += int(rec.get("bytes_in", 0) or 0)
                if rec.get("requests"):
                    continue  # its requests are lines of their own
                sessions["connect_only"] += 1
                ev = "connect"  # someone connected and sent nothing a decoy could parse: still a touch
            elif (e := _epoch(ts)) is not None:
                times[src].append(e)
            _forensics(rec, src, ts, http_clients, ja4s, disguised, forwarded, indicators, frameworks)
            name = str(rec.get("decoy", "?"))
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
                canary_hits.append({k: rec.get(k) for k in ("ts", "decoy", "src", "canary_seen", "leaked_from",
                                                            "cross_decoy", "path", "verb") if rec.get(k)})
    for c in canary_hits:  # lines written before leaked_from existed: resolve from the up lines
        if "leaked_from" not in c and (found := [traces[x] for x in c["canary_seen"] if x in traces]):
            c["leaked_from"] = found
            if any(f.split(": ", 1)[0] != c.get("decoy") for f in found):
                c["cross_decoy"] = True
    ranked = sorted(sources.items(), key=lambda kv: (-kv[1]["events"].get("hit", 0), -kv[1]["requests"]))
    rhythm = []
    for src, ts_list in times.items():
        ts_list.sort()
        if c := cadence([b - a for a, b in zip(ts_list, ts_list[1:])]):
            rhythm.append({"src": src, **c})
    rhythm.sort(key=lambda r: -r["gaps"])
    chain = verify(paths)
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
        "sessions": sessions,
        "cadence": rhythm[:top],
        "disguised": disguised[-top * 3:],
        "forwarded_for": forwarded[-top * 3:],
        "frameworks": sorted(({"framework": k, "lines": v["lines"], "sources": sorted(v["sources"])[:10],
                               "indicators": sorted(v["indicators"])[:10], "best": v["best"]}
                              for k, v in frameworks.items()), key=lambda f: -f["lines"]),
        "indicators": [{"type": k[0], "value": k[1], "count": v["count"], "sources": len(v["sources"]),
                        "first": v["first"]}
                       for k, v in sorted(indicators.items(), key=lambda kv: -kv[1]["count"])][:top * 2],
        "tls_clients": [{"ja4": k, "count": v["count"], "sources": len(v["sources"]), "sni": sorted(v["sni"])[:5],
                         "alpn": sorted(v["alpn"])[:4]}
                        for k, v in sorted(ja4s.items(), key=lambda kv: -kv[1]["count"])][:top],
        "http_clients": [{"hfp": k, "count": v["count"], "sources": len(v["sources"]), "client": v["client"],
                          "order": v["order"], "user_agents": [u for u, _ in v["uas"].most_common(3)]}
                         for k, v in sorted(http_clients.items(), key=lambda kv: -kv[1]["count"])][:top],
        "tcp": [{"src": s, "rtt_ms": round(sorted(v["rtt"])[len(v["rtt"]) // 2], 2) if v["rtt"] else None,
                 "os_hint": v["os"].most_common(1)[0][0] if v["os"] else ""}
                for s, v in sorted(tcp.items(), key=lambda kv: -len(kv[1]["rtt"]))][:top],
        "chain": chain,
    }


RANK = {"high": 3, "medium": 2, "low": 1}


def _forensics(rec: dict, src: str, ts: str, http_clients, ja4s, disguised, forwarded, indicators,
               frameworks) -> None:
    if h := rec.get("hfp"):
        c = http_clients.setdefault(str(h), {"count": 0, "sources": set(), "client": "", "order": "",
                                             "uas": Counter()})
        c["count"] += 1
        c["sources"].add(src)
        c["client"] = c["client"] or str(rec.get("client", ""))
        c["order"] = c["order"] or str(rec.get("hdr_order", ""))
        if ua := rec.get("ua"):
            c["uas"][str(ua)] += 1
    tls = rec.get("tls") if isinstance(rec.get("tls"), dict) else {}
    if j := tls.get("ja4"):
        t = ja4s.setdefault(str(j), {"count": 0, "sources": set(), "sni": set(), "alpn": set()})
        t["count"] += 1
        t["sources"].add(src)
        if tls.get("sni"):
            t["sni"].add(str(tls["sni"]))
        for a in tls.get("alpn") or []:
            t["alpn"].add(str(a))
    why = [f"browser user agent, but {rec['ua_mismatch']}"] if rec.get("ua_mismatch") else []
    if rec.get("os_mismatch"):
        why.append(str(rec["os_mismatch"]))
    if rec.get("headless"):
        why.append("headless browser")
    if why:
        disguised.append({"ts": ts, "src": src, "decoy": rec.get("decoy"), "ua": rec.get("ua", ""),
                          "client": rec.get("client", ""), "why": "; ".join(why)})
    hdr = rec.get("hdr") if isinstance(rec.get("hdr"), dict) else {}
    if fw := [f"{k}: {hdr[k]}" for k in ("x-forwarded-for", "forwarded", "x-real-ip", "via") if hdr.get(k)]:
        forwarded.append({"ts": ts, "src": src, "headers": fw})
    iocs = rec.get("iocs") if isinstance(rec.get("iocs"), dict) else {}
    for kind in ("urls", "ips", "domains"):
        for v in iocs.get(kind) or []:
            i = indicators.setdefault((kind[:-1], str(v)), {"count": 0, "sources": set(), "first": ts})
            i["count"] += 1
            i["sources"].add(src)
    counted: set[str] = set()
    for m in rec.get("intel") or []:
        if not isinstance(m, dict):
            continue
        f = frameworks.setdefault(str(m.get("fw")), {"lines": 0, "sources": set(), "indicators": set(), "best": ""})
        if str(m.get("fw")) not in counted:  # a line counts once per framework, however many match
            counted.add(str(m.get("fw")))
            f["lines"] += 1
        f["sources"].add(src)
        f["indicators"].add(f"{m.get('type')}={m.get('value')}" + (f" (shared x{m['shared']})" if m.get("shared")
                                                                     else ""))
        if RANK.get(str(m.get("conf")), 0) > RANK.get(f["best"], 0):
            f["best"] = str(m.get("conf"))


def _safe(value) -> str:
    text = str(value)
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def format_report(s: dict) -> str:
    sess = s.get("sessions") or {}
    out = [f"{s['touches']} touch(es) in {s['lines']} telemetry line(s)"
           + (f" ({s['counted_past_cap']} only counted, past the telemetry cap)" if s["counted_past_cap"] else "")
           + (f"; {sess['connect_only']} connection(s) sent nothing parseable" if sess.get("connect_only") else "")]
    ch = s.get("chain") or {}
    if ch.get("chained") or ch.get("break"):
        if ch.get("ok"):
            out.append(f"Telemetry chain intact over {ch['chained']} line(s)"
                       + (f" ({ch['unchained']} older unchained)" if ch.get("unchained") else "")
                       + (f", restarted {ch['restarts']}x" if ch.get("restarts") else "")
                       + f"; head sha256 {ch['head']}")
        else:
            b = ch["break"]
            out.append(f"TELEMETRY CHAIN BROKEN at {Path(b['file']).name} line {b['line']}: {b['why']}")
    if s["canary_seen"]:
        out.append("\nCANARY IDS SENT TO A DECOY (a planted value was used):")
        for c in s["canary_seen"]:
            origin = f"  taken from {'; '.join(c['leaked_from'])}" if c.get("leaked_from") else ""
            cross = "  [CROSS-DECOY]" if c.get("cross_decoy") else ""
            out.append(f"  {c.get('ts')}  {_safe(c.get('src'))} -> {c.get('decoy')}  {', '.join(c['canary_seen'])}  "
                       f"{_safe(c.get('path') or c.get('verb') or '')}{origin}{cross}")
    if s.get("frameworks"):
        out.append("\nFramework indicators (leads, not attribution; `fletch fingerprint` weighs them):")
        for f in s["frameworks"]:
            out.append(f"  {_safe(f['framework'])}  {f['lines']} line(s), best {f['best'] or '?'}, sources "
                       f"{', '.join(map(_safe, f['sources']))}: {'; '.join(map(_safe, f['indicators']))[:240]}")
    if s.get("disguised"):
        out.append("\nDisguised clients:")
        for d in s["disguised"]:
            out.append(f"  {d['ts']}  {_safe(d['src'])} -> {d.get('decoy')}  {_safe(d['why'])}  "
                       f"ua {_safe(d.get('ua'))[:90]}")
    if s.get("cadence"):
        out.append("\nRequest rhythm (sources with 5+ requests):")
        for r in s["cadence"]:
            out.append(f"  {_safe(r['src']):<40} {r['label']:<15} {r['gaps']} gaps, median {r['median_s']}s, "
                       f"spread {r['cv']}")
    if s.get("indicators"):
        out.append("\nIndicators in what clients sent:")
        for i in s["indicators"]:
            out.append(f"  {i['type']:<6} {_safe(i['value'])[:120]}  x{i['count']}  {i['sources']} source(s)  "
                       f"first {i['first']}")
    if s.get("forwarded_for"):
        out.append("\nProxy headers (claimed by the client; may be forged):")
        for f in s["forwarded_for"]:
            out.append(f"  {f['ts']}  {_safe(f['src'])}  {_safe('; '.join(f['headers']))[:160]}")
    if s.get("tls_clients"):
        out.append("\nTLS clients (JA4):")
        for t in s["tls_clients"]:
            sni = f"  sni {', '.join(map(_safe, t['sni']))}" if t["sni"] else ""
            out.append(f"  {_safe(t['ja4'])}  x{t['count']}  {t['sources']} source(s){sni}")
    if s.get("http_clients"):
        out.append("\nHTTP clients (header order):")
        for h in s["http_clients"]:
            label = h["client"] or "unlabelled"
            out.append(f"  {h['hfp']}  {label:<16} x{h['count']}  {h['sources']} source(s)  "
                       f"{_safe(h['order'])[:100]}")
    if any(t["rtt_ms"] is not None for t in s.get("tcp", [])):
        out.append("\nTCP (handshake RTT; describes the last hop, which may be a proxy):")
        for t in s["tcp"]:
            out.append(f"  {_safe(t['src']):<40} rtt {t['rtt_ms']} ms  {t['os_hint'] or ''}")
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
