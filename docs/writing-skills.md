# Writing a skill

A skill is a folder, `operator/skills/<name>/`, holding one `SKILL.md`: settings at the top, then the procedure in plain
Markdown. Run `fletch skills --lint` after every change, and add a scenario to `operator/benchmarks/` so that
`fletch bench` can tell you whether it works.

## Format

```
---
name: fruitshell
version: 1.0
description: PowerShell reverse shell carrying text aimed at AI reviewers
attack: [T1059.001, T1095]
triggers: [TCPClient, powershell.exe, "ScriptBlock="]
tools: [block_destination, isolate_host]
report_sections: [Summary, Evidence, Verdict, Next steps]
---
Q1  Did powershell.exe hold a long-lived outbound connection ...?
    yes -> Q2    no -> Q3    missing -> U1
...
```

Frontmatter is a strict subset of YAML: one `key: value` per line, values a scalar or a one-line `[list]`; quote
anything with punctuation. Anything else is refused. `name` and `description` follow Anthropic's SKILL.md format,
so the folder stays readable elsewhere. A skill never defines tools; it names operator tools, and the temperament
still decides whether they exist.

## End nodes

`M`, `S`, `B` and `U` nodes end the walk as malicious, suspicious, benign or unknown, and begin with that word. Benign
needs a reason found in the evidence, such as an inventory line. A skill that finds none of its own signs has only
ruled itself out, so that branch ends in `unknown`:

```
B1  benign: a scheduled, signed, inventoried backup job. Say which inventory line confirms it.
U2  unknown: not this family, which clears nothing. Say what the evidence leaves unexplained.
```

## Checks on a question

A question can say what its yes looks like in the evidence, as a pattern:

```
Q1  Did powershell.exe hold a long-lived outbound connection ...?
    yes -> Q2    no -> Q3    missing -> U1
    Check: Sysmon EventID=3 NetworkConnect Image="[^"]*(?:powershell|pwsh)\.exe"
```

Code holds it against every line the tools returned: a yes with no matching line, or a no with one, is a path
problem. Two models can agree on a wrong reading; a pattern does not. Keep checks to facts a log line settles.

## Prescribing a response

A malicious end node can prescribe its response under the node, by role rather than by value:

```
M1  malicious: a relay to a third party ...
    Respond: block_destination(host=target, address=destination), isolate_host(host=target)
```

Roles are `target`, `source`, `destination`, `account` and `hash`. Lint checks that each tool is in the skill's
`tools`, is a change or probe with an `undo` and a `verify`, and that every required argument is mapped to a role
whose kind fits the argument's `kind`. [Pursuit](unattended.md#pursuit-a-confident-verdict-carried-out) carries them out, only with values found in verified evidence.
