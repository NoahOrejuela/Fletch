# Upgrading

## To 0.18

New skill: copy `skills/encoded-powershell` from `fletch/data/operator` into an operator folder made earlier, and take
`skills/fruitshell` again. `powershell.exe` alone no longer calls for `fruitshell`, which sent every PowerShell attack to
a tree that covers one family. Name the management tools that start encoded PowerShell in your inventory, with their
account and the machine they come from: that is what lets the new skill call them benign.

## To 0.17.2

Nothing has to change. A run whose prompt outgrows the model's context window no longer ends without a report: Fletch
drops the oldest outputs and goes on, and if it fills up again asks for the report. It still pays to give the server the
context that `fletch doctor` asks for, since a model that cannot see an output has to work from what it noted.

## To 0.17.1

Nothing has to change. In an operator folder made earlier, take the new `scripts/logs.py`, `scripts/posix.py` and
`scripts/windows.ps1` from `fletch/data/operator`: a search now says how many lines matched when it shows only some,
which is how a pursuit notices new activity past the limit. A source of your own that cuts its output should end with
the same line, `note: 65 lines match; the first 20 are shown`.

## To 0.17

Nothing has to change. To [tell a SIEM](siem.md) what the tools do, copy `siem.toml` from `fletch/data/operator`.

## To 0.16

Nothing has to change. To get the [host tools](host-tools.md) in an operator folder made earlier, copy `hosts.toml`,
`scripts/host.py`, `scripts/posix.py`, `scripts/windows.ps1` and `scripts/cloud_iam.py` from `fletch/data/operator`, and
the "Real hosts", "IAM" and "Responses" parts of `tools.toml`.

## To 0.15.1

An end node must begin with its verdict (`B1  benign: ...`), and "not this family" is `unknown`, not benign. The
watcher pauses on a skill that breaks this, and `fletch skills --lint` names the node. In an operator folder made
earlier, take `fruitshell`, `reverse-shell-relay`, `ransomware-llm` and `ssh-bruteforce` from `fletch/data/operator`,
and in your own skills turn a benign node that only rules the skill out into a `U` node. Every `unknown` now asks for
human review.

## To 0.15

An operator folder made by an earlier version needs a few lines deleted; `fletch skills --lint` names each one:

| In | Delete | Because |
|---|---|---|
| skills | `fallback: ...` | A stage that stalls writes its report. |
| skills | `uses: [...]`, and any skill with `kind: method` | What every skill needs goes in `core.md`, once. |
| `unattended.toml`, `[rule.pursue]` | `order` | Evidence is always preserved before containment. |
| `unattended.toml`, `[rule.pursue]` | `second_key` | Every action needs the second key. |

Then take the new Evidence and Final report sections of `core.md` and step 3 of the `triage` skill from
`fletch/data/operator`: evidence is cited by line number only (`[E2:L5]`), and `record_evidence` is gone. Cases,
journals and audit logs written by 0.13 and 0.14 are read as they are. [DESIGN.md](../DESIGN.md#less-harness-015) says why.
