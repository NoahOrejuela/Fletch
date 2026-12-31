# Configuration

## The operator folder

| File | Decides |
|---|---|
| `operator/core.md` | Rules every stage carries: role, evidence rules, verdicts, report format. |
| `operator/skills/<name>/SKILL.md` | One skill: frontmatter (`name`, `description`, `kind`, `triggers`, `tools`, `min_temperament`, `report_sections`, `version`, `min_evidence`, `attack`) and the procedure. |
| `operator/skills/<name>/notes.md` | Optional short rules appended to that skill. |
| `operator/tools.toml` | The only tools a run can call: fixed commands, no shell, `read` / `change` / `probe` risk, `base = true` for evidence tools offered in every stage. A change tool can name its `undo`, a read tool that checks it worked (`verify`), how long to wait before checking (`settle_seconds`), and whether it is `disruptive`; arguments can carry a `kind` (ip, cidr, host, domain, account, hash, port). |
| `operator/temperament.toml` | Levels, lowest first: allowed risk classes, approval (`auto`, `ask`, `deny`), step, time and stage limits, stance, `review_below`. |
| `operator/scope.toml` | The assets a run may act on (host patterns, networks). Without it, every scope-checked argument is refused. `protect` lists assets no response may ever touch (domain controllers, the model server); loopback, link-local and Fletch's own host and model servers are always protected. |
| `operator/hosts.toml` | Machines besides this one that the [host tools](host-tools.md) may reach, by SSH or WinRM. One that is not listed is never contacted. |
| `operator/siem.toml` | The [SIEMs](siem.md) that hear what the tools do. The starter names none. |
| `operator/unattended.toml` | Unattended mode: rules that route alerts to runs, the tools each rule may run on its own and their bounds, budgets, expiries, the notifier. |

The starter folder ships a `triage` router, six skills with a decision tree (`encoded-powershell`, `fruitshell`, `reverse-shell-relay`,
`ssh-bruteforce`, `aspx-webshell`, `ransomware-llm`), `deception`, the general `ir-malware-host`, [tools for real hosts](host-tools.md),
and example response tools that only print what they would do.

## Temperaments

A temperament sets how much a run may do. The starter has three; `--temperament` picks one.

| Level | May use | Approval | Notes |
|---|---|---|---|
| `low` | read | none needed | Observes and reports. |
| `medium` | read, change | asks before each change | |
| `high` | read, change, probe | automatic | Requires `--reason`. |

In unattended mode, what runs without a person comes from each rule instead; see [Unattended mode](unattended.md).

## Environment variables

| Variable | Default | Sets |
|---|---|---|
| `FLETCH_BASE_URL`, `FLETCH_MODEL`, `FLETCH_API_KEY` | `http://localhost:8000/v1` | The main model: an OpenAI-compatible `/v1` URL, the name the server knows it by, and a key if it wants one. |
| `FLETCH_MAX_TOKENS` | `4096` | Longest reply. |
| `FLETCH_TEMPERATURE` | `0.2` | Sampling temperature. |
| `FLETCH_TIMEOUT` | `600` | Seconds to wait for one reply. Raise it for a model on a CPU. |
| `FLETCH_EXTRA_BODY` | | JSON merged into each request, for server-specific settings. |
| `FLETCH_VERIFY_*` | | Second opinion, and the second key in a pursuit. |
| `FLETCH_REPORT_*` | main model | Drafts incident reports. |
| `FLETCH_REFLECT_*` | main model | Diagnoses runs for `fletch improve`. |

Each `_*` set takes `_BASE_URL`, `_MODEL` and `_API_KEY`.
