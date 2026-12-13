---
name: deception
version: 1.0
description: Someone is mapping the network; deploy decoy services with traceable bait and watch what they touch
triggers: [nmap, masscan, zgrab, "port scan", "lateral movement"]
tools: [lebel_lint, lebel_deploy, lebel_status, lebel_report, lebel_stop]
min_temperament: medium
uses: [reading-attacker-content]
report_sections: [Summary, Evidence, Verdict, Deception, Next steps]
---
Decoys are services you own that nothing legitimate uses: any touch is a lead, and a canary id coming back means
someone used bait they stole. Deploying them is a change; it never touches the attacker.

Q1  Is the scanning source a known scanner or admin host in the inventory, inside its schedule?   source: inventory.log
    yes -> B1    no -> Q2    missing -> Q2
Q2  Do the decoy profiles pass lebel_lint with no errors?
    yes -> D1    no -> S1
D1  Deploy: lebel_deploy with a bind address on a host you own in the scanned segment (scope decides; loopback
    for a test) and a canary id of letters and digits built from the incident, then lebel_status: every decoy up?
    yes -> W1    no -> S1
W1  Watch: lebel_report and read_log on lebel.jsonl. A canary id sent to a decoy, or a source touching several
    decoys, is attacker activity.
    canary seen -> M1    touches only -> S2    nothing yet -> S3
M1  malicious: planted bait was used. Quote the telemetry line with canary_seen and the source.
    Next steps: [change] block the source; [read] find where the bait was stolen from; [read] check other hosts for the source.
S1  suspicious: recon from an unknown source, decoys not deployed (lint errors or a failed start). Say why.
S2  suspicious: decoys touched, no bait used yet. Name the sources, paths and any HASSH or user agent.
S3  suspicious: decoys up and quiet. Leave them running; say how to stop them (lebel_stop).
B1  benign: the organisation's own scanner. Quote the inventory line. Do not deploy.

The Deception section says what you deployed, where, which canary id, and how to stop it. Never put a real
credential, key or hostname in bait: profiles are operator-owned and lint refuses unsafe ones.
