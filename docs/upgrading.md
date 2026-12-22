# Upgrading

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
