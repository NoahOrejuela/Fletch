<p align="center">
  <img src="brand/fletch-logo.svg" alt="Fletch" width="200">
</p>

<p align="center">
  <b>A defensive security harness for self-hosted language models.</b><br>
  Give it an alert. It investigates, cites its evidence, and stays inside the limits you set.
</p>

<p align="center">
  <a href="https://github.com/NoahOrejuela/Fletch/actions/workflows/tests.yml"><img src="https://github.com/NoahOrejuela/Fletch/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-black" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/dependencies-none-black" alt="no dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-black" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#contributing">Contributing</a>
</p>

---

Fletch runs security investigations with a model you host yourself, behind any OpenAI-compatible server (llama.cpp,
Ollama, vLLM, SGLang). Each procedure it knows is a **skill**: one folder with one Markdown file. The model reads logs
and reasons; plain code decides which tools exist, checks every claim against the evidence, and works out how far to
trust the verdict.

> [!NOTE]
> Fletch is alpha software. Expect rough edges, and review the tools you give it before you point it at anything real.

## Features

- **Evidence you can check.** Every claim cites a numbered line of tool output, and code looks each one up.
- **Confidence worked out by code.** High needs a verified report, a valid path through the skill's decision tree, and
  a second model that agrees.
- **Limits in code, not prompts.** Fixed commands with no shell, an asset scope, risk levels and a hash-chained audit
  log.
- **Unattended mode.** Alerts become investigations. With a rule that allows it, a confident malicious verdict is
  contained, verified and can be undone, narrated live as it happens.
- **Incident reports.** Timeline, indicators, ATT&CK techniques, and the agentic attack frameworks the evidence points
  to.
- **Decoys.** Fake HTTP, Redis, FTP, SSH and Kubernetes services that record every touch. No model needed.
- **A benchmark.** 18 graded scenarios, attacks and lookalikes that are not, to see whether your model is up to it.
- **Nothing to install but Python.** Standard library only, on Linux, macOS and Windows.

## Quickstart

You need Python 3.11 or newer, and a model server for investigations.

```bash
git clone https://github.com/NoahOrejuela/Fletch && cd Fletch
pip install -e .
fletch init          # creates ./operator (yours to edit) and ./state
```

Point it at your model and check the setup. `doctor` prints a fix for anything it finds:

```bash
export FLETCH_BASE_URL=http://localhost:8000/v1
export FLETCH_MODEL=<model name your server expects>
fletch doctor
```

Then investigate one of the sample logs:

```bash
fletch run "A PowerShell script ran on wks07. Telemetry in wks07_revshell.log, inventory in inventory.log."
```

The starter's response tools only simulate what they do, so nothing real is blocked or isolated. On Windows, or with a
small model on Ollama, see [Getting started](docs/getting-started.md).

### No model? Try a decoy

```bash
fletch lebel new internal-api -o decoys    # a fake internal API, with bait
fletch lebel run decoys                    # listens on 127.0.0.1:8080; Ctrl-C to stop

# in a second terminal
curl -A sqlmap/1.7 http://127.0.0.1:8080/actuator/env
fletch lebel report lebel.jsonl            # who touched what
```

## Usage

| Command | Does |
|---|---|
| `fletch run "TASK"` | Investigates one task. Add `--shadow` to check actions without running them. |
| `fletch show RECORD` | Prints a run as a readable transcript. |
| `fletch report init RUN`, then `fletch report build case.toml` | Builds an incident report from one or more runs. |
| `fletch watch` | Unattended mode: handles alerts dropped into `state/inbox/`. |
| `fletch follow` | Shows live what unattended runs are doing. |
| `fletch queue` / `fletch case` | Approves queued actions; holds, resumes or undoes a case. |
| `fletch fingerprint RUN` | Names the agentic attack frameworks a run's evidence points to. |
| `fletch lebel` | Creates, runs and reports on decoys. |
| `fletch bench` | Grades your model on the scenarios. Changes nothing. |
| `fletch improve` | Edits skill notes, and keeps only edits that raise the bench score. |
| `fletch skills` / `fletch tools` | Lists your skills, and what each temperament lets a run use. |
| `fletch doctor` | Checks the whole setup. |
| `fletch audit verify` | Checks the audit log for tampering. |

For a run that may take action, name the temperament (`low`, `medium` or `high`) and why:

```bash
fletch run "..." --temperament high --reason "IR-2026-117" --shadow
fletch run "..." --quiver triage,fruitshell    # only these skills
```

A second model can give an independent verdict. It sees only the task, the raw evidence and the decision tree:

```bash
export FLETCH_VERIFY_BASE_URL=http://localhost:8001/v1
export FLETCH_VERIFY_MODEL=<second model>
```

`fletch COMMAND --help` lists every option.

## How it works

```mermaid
flowchart LR
    A[Alert or task] --> B[Triage skill]
    B -->|cites a trigger line| C[Procedure skill]
    C --> D[Report]
    D --> E{Checked by code}
    E -->|one chance to fix| C
    E --> F[Second model]
    F --> G[Verdict and confidence]
```

1. **The limits are set first.** The skills and tools a run may use are fixed before the model sees anything.
2. **One skill at a time.** Triage picks a procedure by citing a line that calls for it. Each stage starts with a fresh
   context and the evidence carried to it.
3. **Code checks the report.** Cited lines must exist, indicators must come from the evidence, and the path through the
   decision tree must lead to the verdict.
4. **Doubt goes to a person.** Low confidence, disagreement between models or an attempt to leave the scope is flagged
   for review.

[How a run works](docs/how-it-works.md) has the detail, and [DESIGN.md](DESIGN.md) the reasoning, including what was
tried and removed.

## Documentation

| Guide | Covers |
|---|---|
| [Getting started](docs/getting-started.md) | Requirements, Windows, small models, troubleshooting, exit codes |
| [How a run works](docs/how-it-works.md) | Stages, evidence, verification, confidence |
| [Configuration](docs/configuration.md) | The operator folder, temperaments, environment variables |
| [Sending to a SIEM](docs/siem.md) | Splunk, Elastic and Wazuh hear what the tools do |
| [Tools for real hosts](docs/host-tools.md) | Evidence, IAM checks and responses on Windows, Linux and macOS |
| [Writing a skill](docs/writing-skills.md) | Skill format, decision trees, prescribed responses |
| [Unattended mode](docs/unattended.md) | Alerts, rules, approvals, pursuit and undo |
| [Incident reports](docs/incident-reports.md) | Building reports, framework fingerprinting |
| [Decoys](docs/decoys.md) | Lebel profiles, telemetry and deployment |
| [Benchmarking and improving](docs/benchmarking.md) | Grading a model, improving skills |
| [Upgrading](docs/upgrading.md) | What to change when you move to a new version |

## Contributing

Bug reports, fixes, new skills and bench results for a model you tried are all welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md), and include the output of `fletch doctor` when you
[open an issue](https://github.com/NoahOrejuela/Fletch/issues).

```bash
python -m unittest discover -s tests
```

Logos and the rules for using them are in [`brand/`](brand).

## Responsible use

Fletch is for defensive work: logs and hosts you are authorised to investigate, and decoys on infrastructure you own.
Review every tool before you replace the starter ones with real actions, and keep real secrets out of decoy profiles.
Fingerprinting names tooling, never an actor. A finding flagged for human review needs a human.

## License

[MIT](LICENSE). The bundled indicator set is from
[agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections), also MIT.
