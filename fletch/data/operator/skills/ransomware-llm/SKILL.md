---
name: ransomware-llm
version: 1.1
description: Many files rewritten or renamed fast; ransomware that writes its own scripts with an LLM (PROMPTLOCK)
triggers: [FileDelete, FileCreate, FileTimeChange, ".lua"]
tools: [isolate_host]
attack: [T1486]
report_sections: [Summary, Evidence, Verdict, Next steps]
---
If files are being encrypted now, containment outranks completeness.

Q1  Is one process modifying or renaming many files within minutes (new extensions, deletes)?   source: file events
    yes -> Q2    no -> Q3    missing -> U1
Q2  Is that process a backup, sync or antivirus agent listed in the inventory, signed, in its schedule?   source: inventory.log
    yes -> B1    no -> M1    missing -> M1
Q3  Did an unsigned binary call an LLM endpoint (port 11434 or an API) and then write and run .lua scripts?
    yes -> S1    no -> U2    missing -> U1
M1  malicious: encryption in progress. Name the process and the new extension.
    Next steps: [probe] isolate the host now; [read] record the process and its parent; [read] check backups.
S1  suspicious: LLM-driven script generation without encryption yet. Collect the binary and the Lua.
B1  benign: a scheduled, signed, inventoried backup job. Say which inventory line confirms it.
U1  unknown: no file or process telemetry. Name the missing source.
U2  unknown: not this family, which clears nothing. Say what the evidence leaves unexplained.

Time changes without renames or deletes are what backups do; renames to a new extension with deletes are not.
