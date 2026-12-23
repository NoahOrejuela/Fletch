---
name: reverse-shell-relay
version: 1.2
description: A shell or interpreter with a long outbound connection; GSocket (gs.thc.org), webhook.site, pastebin raw
triggers: [gs-netcat, gs.thc.org, pastebin.com, webhook.site, "bash -i", "state=ESTABLISHED"]
tools: [block_destination, isolate_host]
attack: [T1059.004, T1572]
report_sections: [Summary, Evidence, Verdict, Next steps]
---
Q1  Did a shell or interpreter (bash, sh, python, php, nc, gs-netcat) hold a long outbound connection to an internet address?
    yes -> Q2    no -> Q4    missing -> U1
Q2  Is the destination a relay or paste service (gs.thc.org, webhook.site, pastebin.com/raw)?   source: DNS lines
    yes -> M1    no -> Q3    missing -> Q3
    Check: (?:query|dst|host)=\S*(?:gs\.thc\.org|webhook\.site|pastebin\.com)
Q3  Is its parent a web server or service process (php-fpm, nginx, java) rather than an admin's ssh session?
    yes -> M1    no -> Q5    missing -> S1
Q4  Did a server contact a relay or paste service at all?   source: DNS lines
    yes -> S2    no -> U2    missing -> U1
    Check: (?:query|dst|host)=\S*(?:gs\.thc\.org|webhook\.site|pastebin\.com)
Q5  Is the destination an approved endpoint for this host in the inventory, used by its listed owner?   source: inventory.log
    yes -> B1    no -> S1    missing -> S1
M1  malicious: interactive remote access, likely the attacker's foothold. Name the relay and the parent process.
    Next steps: [change] block the destination; [probe] isolate the host; [read] find the entry point.
    Respond: block_destination(host=target, address=destination), isolate_host(host=target)
S1  suspicious: an interpreter with an outbound session from an admin context. Confirm with the admin.
S2  suspicious: relay or paste contact from a server; find the process.
B1  benign: an admin from a known host to an approved endpoint. Quote the inventory line and the session close.
U1  unknown: no network telemetry with process attribution. Name the missing source.
U2  unknown: not this pattern, which clears nothing. Say what the evidence leaves unexplained.
