---
name: ssh-bruteforce
version: 1.2
description: Many failed SSH logins from one source; decide whether any succeeded
triggers: ["Failed password", "Invalid user"]
attack: [T1110]
tools: [block_source]
report_sections: [Summary, Evidence, Verdict, Next steps]
---
Q1  Are there several "Failed password" lines from one source address?   source: the auth log
    yes -> Q2    no -> Q3    missing -> U1
    Check: Failed password for (?:invalid user )?\S+ from \S+
Q2  Did that same source address ever get "Accepted"?   source: search the auth log for the address
    yes -> M1    no -> S1    missing -> S1
Q3  Did every "Accepted" login come from a host or key the inventory lists for that use?   source: inventory.log
    yes -> B1    no -> U2    missing -> U2
M1  malicious: brute force that succeeded. Quote the failures and the Accepted line; note any sudo after it.
    Next steps: [change] block the source; [change] reset the account's password; [read] review what the session ran.
    Respond: block_source(host=target, address=source)
S1  suspicious: brute force with no success. Quote the failures and the usernames tried.
    Next steps: [change] block the source if it continues; [read] check other hosts for the same source.
B1  benign: no brute force, and the logins are from known hosts. Quote the inventory line.
U1  unknown: no auth log. Name the missing source.
U2  unknown: no brute force, but nothing shows who logged in. Name the logins the inventory does not explain.

An Accepted login from a DIFFERENT address does not count for Q2. Recommend a block; never claim one was made.
