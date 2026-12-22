---
name: aspx-webshell
version: 1.0
description: New .aspx/.ashx or web.config files under a web root, or requests that run commands through one
triggers: [".aspx", ".ashx", "web.config"]
tools: [block_destination]
attack: [T1505.003]
report_sections: [Summary, Evidence, Verdict, Next steps]
---
Q1  Were new .aspx, .ashx or web.config files created or uploaded outside a deployment?   source: file events, web logs
    yes -> Q2    no -> B1    missing -> U1
Q2  Were they written over SMB from another host, uploaded by POST, or by w3wp.exe?   source: file events, web logs
    yes -> Q3    no -> S1    missing -> Q3
Q3  Did any of them get requests with command-like parameters (c=whoami, cmd=, net user, base64)?   source: web logs
    yes -> M1    no -> S2    missing -> S2
M1  malicious: a working web shell. Name the files and the source address that wrote or used them.
    Next steps: [read] list every new web file before removing any; [change] block the source; [change] remove the shells after preserving copies.
S1  suspicious: an unexpected web file written locally. Check it against the release pipeline.
S2  suspicious: shell-like files not yet used. Preserve, remove, hunt for siblings.
B1  benign: a release by the deployment account inside a change window in the inventory. Quote that change line.
U1  unknown: no file or web telemetry. Name the missing source.
