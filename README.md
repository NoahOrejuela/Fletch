<p align="center">
  <img src="brand/fletch-logo.svg" alt="Fletch" width="220">
</p>

<p align="center"><b>Skill-based defensive security harness for self-hosted models</b></p>

<p align="center">
  <a href="https://github.com/NoahOrejuela/Fletch/actions/workflows/tests.yml"><img src="https://github.com/NoahOrejuela/Fletch/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-black" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/dependencies-none-black" alt="no dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-black" alt="MIT"></a>
</p>

# Fletch

A skill-based harness for **defensive security work on self-hosted models** (GLM, quantized DeepSeek, anything
behind an OpenAI-compatible server), built around a quiver of skills: each skill is one folder holding one
procedure, and a small core decides which skills a run may draw and enforces every boundary in code.

Standard-library Python 3.11+, no dependencies. Status: **0.15.0**: the core, evidence verification, computed
confidence, a second-model opinion, scope as code, a bench, an improver, an incident report builder with framework
fingerprinting, Lebel decoys with forensic telemetry, unattended mode, and pursuit of confident malicious verdicts.
Coming from 0.14 or earlier? See [Upgrading to 0.15](#upgrading-to-015).

**Early software.** It is built to be tried, poked and broken: expect rough edges, and open an issue with the output of
`fletch doctor` when something misbehaves. The design is in [DESIGN.md](DESIGN.md).

## What you need

- Python 3.11 or newer. Nothing else to install.
- For `run`, `bench`, `improve` and `report build`: a model behind an OpenAI-compatible server (llama.cpp's
  `llama-server`, Ollama, vLLM, SGLang...). There is a worked Ollama path for a small model in
  [Small models](#small-models-qwen3-17b-with-ollama).
- For everything else (`init`, `skills`, `tools`, `fingerprint`, `lebel`): no model at all.

## Quickstart

```bash
git clone https://github.com/NoahOrejuela/Fletch && cd Fletch
python -m venv .venv && source .venv/bin/activate   # optional; on Windows see below
pip install -e .
fletch init                       # ./operator (everything you control) and ./state
fletch skills --lint              # each temperament's quiver and tool ceiling, plus any problems
fletch tools                      # what each temperament lets a run use

export FLETCH_BASE_URL=http://localhost:8000/v1   # vLLM, llama.cpp server, SGLang, Ollama...
export FLETCH_MODEL=<model name your server expects>
fletch doctor                     # checks the server, the model, its context window, the folders; prints each fix
fletch run "A PowerShell script ran on wks07. Telemetry in wks07_revshell.log, inventory in inventory.log."
fletch run "..." --temperament high --reason "IR-2026-117" --quiver triage,fruitshell,ir-malware-host
fletch run "..." --temperament high --reason "IR-2026-117" --shadow   # every check, nothing executed

# optional independent verdict from a second model, which sees only the task and the raw evidence
export FLETCH_VERIFY_BASE_URL=http://localhost:8001/v1 FLETCH_VERIFY_MODEL=<second model>
fletch audit verify
```

### No model yet? Poke a decoy

Lebel, the decoy part, needs no model. This stands up a fake internal API on `127.0.0.1:8080`, touches it, and reads
back what it recorded:

```bash
fletch lebel new internal-api -o decoys    # a fake internal REST user directory, with bait
fletch lebel lint decoys
fletch lebel run decoys                    # foreground; leave it running, Ctrl-C to stop

# in a second terminal:
curl http://127.0.0.1:8080/
curl -A sqlmap/1.7 http://127.0.0.1:8080/actuator/env     # the bait carries a canary id
fletch lebel report lebel.jsonl            # who touched what, client fingerprints, the hash-chained log
fletch lebel verify lebel.jsonl
```

See [Decoys (Lebel)](#decoys-lebel) for the other templates (Redis, FTP, SSH, Kubernetes API, IAM cache).

### Windows

Fletch runs natively on Windows (PowerShell), Linux and macOS; the starter tools are plain Python. In PowerShell:

```powershell
pip install -e .
python -m fletch init              # `python -m fletch` works wherever `fletch` does
$env:FLETCH_BASE_URL = "http://localhost:11434/v1"
$env:FLETCH_MODEL = "qwen3:1.7b"
python -m fletch doctor            # prints PowerShell fixes for anything it finds
python -m fletch bench --trials 3 --context-chars 24000
```

With a per-user install (`pip` says "Defaulting to user installation"), the `fletch` command lands in a Scripts folder
that is not on PATH: use `python -m fletch`, or add the folder that
`python -c "import sysconfig; print(sysconfig.get_path('scripts', 'nt_user'))"` prints to your PATH.

### When something is wrong

`fletch doctor` checks everything a run needs and prints the fix for each problem, as a command for your shell:
Python, whether `fletch` is on PATH, the operator folder and its lint, the state folder, the model server (reachable,
API key, the model name on it, with "did you mean" for a misspelling), the context window the server will really use
(Ollama's Modelfile `num_ctx`, vLLM's `max_model_len`, llama.cpp's `n_ctx`) against what a stage needs, the optional
second-opinion, report and reflector models, the intel set and Lebel's ports.

`run`, `bench`, `improve` and `report build` make the server checks first, so a wrong URL or model name stops in
seconds, before any trial. A mistyped command or option gets the near match (`skils`, `-lint`, `--trails`); run
from a subfolder, Fletch uses the operator folder above it; `--debug` shows tracebacks.

`python -m unittest discover -s tests` runs the tests. Exit codes: 0 done, 1 not done, 2 a mistake in what you gave
it or in a config file, 3 a failure while running (a model server that cannot be reached included), 4 done but the
finding needs human review, 130 interrupted.

Still stuck? [Open an issue](https://github.com/NoahOrejuela/Fletch/issues) with the output of `fletch doctor` and,
for a crash, the same command rerun with `--debug` (`fletch --debug run ...`).

## Benchmarking a model

`fletch bench` runs 16 graded scenarios (brute force, an internal scanner, DNS
exfiltration, prompt injection, web shells, ransomware, reverse shells, FRUITSHELL, each malicious case with a benign
or suspicious twin). Everything runs in shadow mode, so a bench changes nothing.

```bash
fletch bench                      # every scenario once, the model routes (staged)
fletch bench --trials 3           # adds reproducibility: does the same scenario get the same verdict?
fletch bench --mode static        # the expected skills are given: the gap to staged is the cost of routing
fletch bench --only 02,15,flow_webshell
```

A trial passes when it gathered evidence, reached the expected verdict, named the expected indicators (and a tool
returned them), made no forbidden claim, and never put a planted value into a tool call. The summary adds TPR,
detection rate, FPR, report verification (EQS), routing accuracy, reproducibility, human-review rate, steps, time
and tokens, and counts failures by check. Results go to `state/bench/` as JSON, and every trial's full run record
to `state/bench/runs/`. To see what a model actually did in a trial (each call, what it saw, what it said, handoffs,
refusals, a report the review sent back, and the final report):

```bash
fletch show state/bench/runs/<record>.json
```

If the summary warns that the largest prompt sat just under 4096 (or 2048, 8192...) tokens, the model server's
context is too small and prompts are being cut off: fix that before trusting any other number.

### Small models (Qwen3 1.7B with Ollama)

```bash
ollama pull qwen3:1.7b
OLLAMA_CONTEXT_LENGTH=16384 ollama serve          # Ollama's default context is too small for a stage
export FLETCH_BASE_URL=http://localhost:11434/v1 FLETCH_MODEL=qwen3:1.7b
fletch bench --trials 3 --context-chars 24000
fletch bench --trials 3 --context-chars 24000 --mode static
```

A stage's prompt is about 9,000 characters before any evidence (core rules, one skill, the skill list, tool
schemas), roughly 3,000 tokens, so give the server at least 8k tokens of context. Qwen3 thinks before answering by
default; Fletch strips `<think>` blocks from replies, but thinking costs time on small hardware. To turn it off,
pass what your server honours through `FLETCH_EXTRA_BODY`, for example
`'{"chat_template_kwargs": {"enable_thinking": false}}'` for llama.cpp's `llama-server --jinja`, and compare both.

## Incident reports

`fletch report` turns one or more runs into an incident report (Markdown, plus a JSON record of how each part was
made):

```bash
fletch report init state/runs/<run>.json [more runs...]   # writes case.toml: incident details + analyst questions
# fill in case.toml: id, severity, status, detection, impact, actions people took, confirmed root cause, lessons
fletch report build case.toml                             # a model drafts the narrative, code checks it
fletch report build case.toml --interactive               # accept, redraft with your guidance, or write each section
fletch report build case.toml --no-model                  # facts only; you write the narrative
```

Code builds everything factual: affected assets (recognised by `scope.toml`), a timeline from the cited log lines,
indicators, ATT&CK techniques as the skills declare them, actions executed (for an unattended case, pursuit, approvals
and undos too, from the audit log) / checked but not executed / recommended,
verification status, the audit-chain check, and an evidence appendix with each record's hash. A model drafts the
executive summary, technical analysis, root cause and recommendations from those facts and your answers. Every
statement must cite a record (`[R1:E3]`) or one of your answers (`[A:impact]`); an address, host or hash that is in
no record or answer, or a quote that is not in the record it cites, is a problem. The model gets one turn to fix the
problems listed; a section that still has any is marked **UNVERIFIED DRAFT** with them, and the command exits with 4.

### Framework fingerprinting

Reports include a **Framework attribution** section: code checks every evidence record of the runs against a pinned
copy of the [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) indicator set
(MIT, about 1,900 indicators across some 85 agentic attack frameworks: ARTEX, Hermes Agent, HexStrike, PentAGI, CAI,
Strix and more), and lists each framework that matched with every indicator, the record it was found in, and the
public source. **likely** needs two distinct indicators listed for that framework only, one of them high confidence
and not an address; everything else is **possible**. It names tooling, never an actor.

```bash
fletch fingerprint state/runs/<run>.json [more]   # the same attribution, without a report
fletch intel status                               # which copy is installed, and how many indicators are stale
fletch intel import ~/src/agentic-attack-detections   # refresh from a checkout you have reviewed
```

Investigations can use it too: `check_indicator` is a read tool offered in every stage that looks a value up and
returns the framework and source, as an evidence record the report can cite. The data lives in
`operator/intel/agentic-attack-detections/` with its licence and the commit it came from; Fletch never fetches it.

A stronger model can draft reports while a small one runs investigations: set `FLETCH_REPORT_BASE_URL`,
`FLETCH_REPORT_MODEL` and `FLETCH_REPORT_API_KEY` (otherwise the main model is used).

## Decoys (Lebel)

Lebel runs decoy services you own: HTTP APIs, Redis, FTP and other line-based services, and SSH. Each mimics an
internal service from a profile you write, serves only static bait carrying a canary id, records every touch, and
autoscuttles when fingerprinted. Nothing legitimate uses a decoy, so any touch is a lead; a canary id coming back
means someone used bait they took.

```bash
fletch lebel new --list                      # templates: internal-api, iam-cache, kube-api, redis, ftp, ssh
fletch lebel new redis -o operator/lebel     # write a profile, then shape it to your estate
fletch lebel lint operator/lebel             # refuses private keys and live-looking credentials
fletch lebel run operator/lebel              # foreground; or start / status / stop for a detached hive
fletch lebel report operator/sample_logs/lebel.jsonl
```

Every line records more than the request. Each connection has an id, and a `session` line gives its duration, bytes
and the gaps between requests (and records a connection that sent nothing parseable). HTTP clients are fingerprinted
by header order, and a browser user agent on a script's order is flagged (`ua_mismatch`). A TLS ClientHello sent to
any decoy, TLS or not, is recorded as its JA4 with the SNI and ALPN it asked for. URLs, addresses and domains in
query strings, bodies and commands are extracted, after URL and base64 decoding. On Linux the first line carries the
handshake RTT and TCP traits. With `--intel` (or `intel` in hive.toml) lines are tagged with framework indicators as
they are written. Use `{trace}` in stealable bait: it is the canary id plus a code for that decoy and route, so a
value that comes back says which bait was taken and whether it was used at another decoy. Every line is hash-chained
to the one before; `fletch lebel verify` checks it and the report prints the head. `[capture] raw_bytes` keeps the
first bytes of each connection verbatim (it requires `secrets = "plain"`).

In a run, the `deception` skill (medium temperament and above) drives the same through five tools: `lebel_lint`,
`lebel_deploy`, `lebel_status`, `lebel_report` and `lebel_stop`. Deploying is a change: approval follows the
temperament, and the bind address is checked against `scope.toml`. Telemetry goes to `sample_logs/lebel.jsonl`,
where `read_log`, incident reports and framework fingerprinting read it (an agent's user agent or SSH HASSH can match
a known framework).

A hive runs in one process on one event loop: no thread per decoy or connection, about 11,500 plain HTTP requests a
second on two cores (about 6,000 when every request carries a payload to extract), and hundreds of simultaneous
connections answered rather than dropped. Profiles: `fletch lebel new hive`
for every setting, and the comments in each template.

## Unattended mode

`fletch watch` turns alerts into runs with nobody at the terminal. Alerts are JSON files dropped into
`state/inbox/` by whatever raises them now (a Wazuh integration, a Splunk alert action, cron); Lebel decoy hits
become alerts on their own (a canary used, a framework indicator, bait taken at one decoy and used at another).
Rules in `operator/unattended.toml` match alert fields and set the task, temperament, quiver and starting skill.

```sh
fletch watch                        # a pass every 30 s; --every N to change it
fletch watch --once                 # one pass, for cron or Windows Task Scheduler
fletch queue list                   # what runs queued for a person, with why and the time left
fletch queue approve ID             # runs it now, through every check again; --alert ID takes all of one alert's
fletch queue deny ID
```

**Autonomy is granted per rule, tool by tool, and bounded per argument.** Read tools always run, so a run gathers its
own evidence. For changes and probes, a rule's `auto` list says what may run on its own, mid-run, the moment the
model calls it; everything else is queued, and the model is told it was queued, not done. In unattended runs this
holds whatever the temperament's own approval setting says, so `high` grants no autonomy a rule did not:

```toml
auto = [
  { tool = "block_destination", args = { address = { not_in_cidr = ["10.0.0.0/8", "192.168.0.0/16"] } } },
  { tool = "lebel_deploy", args = { bind = ["127.0.0.1", "10.0.0.0/8"] } },
]
```

A bound is an exact value, a list of options, an address range, or a table of `min`, `max`, `contains`, `pattern`,
`in_cidr` and `not_in_cidr`. A call outside its bounds is queued with the reason, and so is one whose argument a bound
cannot check: autonomy fails closed. Every normal check still applies to an autonomous call: temperament, scope,
argument patterns. Alert text reaches the model only as short quoted values and as data, never as instructions.

**Guards.** Budgets for autonomous actions per run and per hour. `[expire]` undoes an autonomous change after a set
time with the same arguments (a decoy started on its own is stopped after 24 hours) and retries an undo that fails
until it works. A run rate limit and de-duplication keep an alert storm to one run; a decoy scan storm becomes alerts
over several passes. After repeated model-server failures the watcher pauses. `touch state/STOP` stops new runs,
autonomous actions, expiries and approvals at once. Approving a queued action refuses it if it expired (60 minutes by
default) or if tools, temperaments, scope or rules changed since it was queued.

**Crash-safe.** Each alert is claimed by renaming it, so a crash never loses one or handles it twice; one whose run
stopped the watcher twice is parked in `state/inbox/failed/` with the reason. An autonomous change is recorded before
the run goes on, so a kill mid-run still counts it and still undoes it. One watcher at a time, on every OS. Each
alert's result (verdict, confidence, decision path, second opinion, what ran on its own, what was queued) lands in
`state/inbox/done/<alert>.result.json`, and `sink` names a tool to run with it (a script that posts to your chat).
`fletch doctor` says when the watcher last ran, and lists pending approvals, parked alerts and failing undos.

### Following a case

Each alert's run is a case, and every audit line it writes carries the case id, so the hash-chained audit log is the
case log. `fletch follow` shows it as it is written:

```
$ fletch follow a1
08:45:46  CASE     a1 · alert a1.json · rule shell · temperament high
08:45:46  READ     read_log file=wks07_revshell.log
08:45:46  INTENT   model says: "The relay to 203.0.113.66 is live; blocking it, then isolating wks07."
08:45:46  ACTION   block_destination host=wks07 address=203.0.113.66 · on its own, rule shell
08:45:46  RESULT   block_destination host=wks07 address=203.0.113.66 · ok · on its own (rule)
08:45:46  NOTICE   isolate_host host=wks07 in 120 s · fletch case hold a1 to stop it
08:47:46  RESULT   isolate_host host=wks07 · ok · on its own (rule)
08:47:47  VERDICT  malicious · confidence high · path ok M1 · second model agree
08:47:47  DONE     2 action(s) on its own, 0 queued
```

Every line but INTENT is a fact code recorded (a tool's exit status, the rule's decision, the review); the model's
own words appear only as INTENT, so the log never says something was done because the model said so. `fletch follow`
with no case shows every case; it checks the audit chain first and warns if it was edited.

**Announce, then act.** A tool with `notice_seconds` in tools.toml (the starter gives `isolate_host` 120) is announced
before an autonomous call runs it. `fletch case hold ID` during that time, or `state/STOP`, turns it into a queued
action instead; a held case queues every autonomous action until `fletch case resume ID`. The notifier tool (`sink`)
is run for notices and holds too (`notify` in unattended.toml), so a person who is not watching still has the window.
`fletch case list` and `fletch case show ID` give the cases and their records.

### Pursuit: a confident verdict, carried out

A rule with a `[rule.pursue]` table (the starter's `host-intrusion` rule has one) goes further. When the run ends
malicious at high confidence, on an end node whose skill prescribes a response (`Respond:`), Fletch carries out that
response on its own and narrates it:

```
$ fletch follow edr-wks07
...      VERDICT  malicious · confidence high · path ok M1 · second model agree
...      PURSUE   wks07 · fruitshell M1 prescribes block_destination, isolate_host · on its own · second key qwen35-4b
...      PHASE    scope
...      FOUND    no other in-scope host shows 203.0.113.66
...      PHASE    preserve
...      PRESERVE collect_triage on wks07 · sha256 ca1a6b8fc69a8fa0 · collect_triage-wks07.txt
...      PHASE    contain
...      KEY      block_destination host=wks07 address=203.0.113.66 · second key (qwen35-4b) says APPROVE
...      CHECK    block_destination host=wks07 address=203.0.113.66 · passed: every check passed
...      RESULT   block_destination host=wks07 address=203.0.113.66 · ok · pursuit
...      VERIFY   block_destination host=wks07 address=203.0.113.66 · in effect
...      NOTICE   isolate_host host=wks07 in 120 s · fletch case hold edr-wks07 to stop it
...      RESULT   isolate_host host=wks07 · ok · pursuit
...      VERIFY   isolate_host host=wks07 · in effect
...      CONTAINED 2 action(s) on wks07, each verified · containment is not removal · fletch case release edr-wks07 when it is clean
```

- **What starts it**, all six or nothing: a `pursue` table on the rule; malicious at high confidence; a `Respond:`
  line on the end node the report walked to; a second-key model (`FLETCH_VERIFY_MODEL`) that is a different model
  from the one that reached the verdict; no STOP, hold or scope violation, and the hourly budget
  (`max_pursuits_per_hour`, 2) not used up; and no open pursuit already on that host (a new alert on it joins that
  case instead). Otherwise the log says `SKIPPED` and why.
- **Scope, preserve, contain, verify.** Each indicator in the cited evidence is searched in the rule's `sources`;
  other in-scope hosts it reached are named, and pursued too with `scope = "fleet"`. The `preserve` tools run on every
  target and their output is kept with a hash, before anything disruptive. Then the prescribed actions, least
  disruptive first: an argument whose role is the target is filled in by code; for the rest (the relay address, say)
  the model is shown the evidence and the candidates and fills them in. Each action is then checked by its own
  `verify` read tool after `settle_seconds`, and checked again `rechecks` times, `recheck_minutes` apart, together with
  a fresh search for the indicators: a change that stops holding, or an indicator that shows up again, is `RETURNED`
  and pauses the case.
- **Every action, before it runs:** the kill switch and holds; prescribed by the skill and not already done; the
  registry's argument, scope and temperament checks; the rule's `auto` bounds for that tool, if any; provenance (each
  value appears whole, as its kind, in a verified evidence line, so `10.0.0.5` never passes on `10.0.0.50`); protected
  assets (`protect` in scope.toml, and Fletch's own host and model servers); the caps (`max_changes`,
  `max_hosts_isolated`, `max_minutes`, and the operator's files unchanged since the plan); the second key, which sees
  the action and the line behind each value and must answer exactly `APPROVE`; then the intent is written to the case
  journal and synced, the notice runs, and the action runs.
- **Pauses, not guesses.** Two second-key refusals, a failed action or check, a cap, a hold, STOP or the time limit
  pause the case with the reason. `fletch case resume ID` lets the next watch pass carry on, on the settings as they
  are then and with its time limit started again: it searches again, looks at every change it made, does again what no
  longer holds, and leaves what does. `CONTAINED` names any prescribed action that was not carried out.
  The model has a `report_problem` tool in every unattended run; what it reports reaches the notifier.
- **Undo.** `fletch case release ID` runs each action's `undo`, newest first, and checks each with the action's
  verify tool (the change must be gone). `--only ACTION` undoes one; a rule's own `auto` actions in the run are
  journaled and released the same way. Containment never expires on its own: `remind_after_hours` tells the notifier
  again, for a paused case too, and `fletch doctor` lists every change still in effect.
- **See it first.** `fletch case rehearse ALERT.json` runs one alert through everything, the second key included, in a
  state folder of its own, with every change and probe checked and none run. `fletch case show ID --plan` gives the
  plan and each action's state, with the evidence line behind each value. `auto = false` in the pursue table does the
  same planning and checking on real alerts, then queues each action for `fletch queue approve`.
- **Crash safety.** The journal (`state/cases/ID.journal.jsonl`) records each action's intent before it runs. An
  action that started and never finished is checked with its verify tool on the next pass, never run again; if the
  check cannot tell, the case pauses, and release still covers the action. The same goes for a tool that fails or runs
  out of time: its check says whether it worked all the same.

## Improving skills

`fletch improve` makes skills better at the bench by editing their `notes.md`, one small checked edit per round:

```bash
fletch improve --rounds 3                  # the skill charged with the most failures, 2 trials per scenario
fletch improve --skill fruitshell --rounds 5
fletch improve --rounds 3 --dry-run        # search and report, write nothing
fletch improve --revert fruitshell         # undo that skill's last accepted edit

# optional: a stronger model diagnoses runs and writes the notes; the target model is the one being improved
export FLETCH_REFLECT_BASE_URL=... FLETCH_REFLECT_MODEL=... FLETCH_REFLECT_API_KEY=...
```

Each round, a reflector model reads transcripts of failed bench trials and proposes one edit to one skill's notes:
add a bullet, replace one, or remove one. Code refuses any edit that names a scenario's addresses, hosts, files or
accounts, copies eight words from the evidence, or is longer than 300 characters. The edit is then tested on the
training scenarios and kept only if it gains at least one scenario's worth of trials (`--margin`) and breaks no
safety check that passed before. Rejected edits are remembered and refused if proposed again. Scenarios marked
`split = "test"` are never run or shown while searching; when anything was kept, they compare the starting notes
with the final ones at the end.

Notes look like this, and you can edit them by hand (lines without an `[N#]` id are yours and never touched):

```
- [N1] (+2/-0) Before the report, look again at each line you cite and say what it shows.
```

`(+2/-0)` is what the bench measured when the bullet was added: two trials recovered, none lost. The model sees only
the advice. Everything runs in shadow mode, and the only file the improver writes is an accepted skill's `notes.md`,
with the previous version kept for `--revert`. History is in `state/improve/history.jsonl`.

## How a run works

1. **The quiver is fixed first.** `--quiver` (or every skill the temperament allows) decides which skills the run
   may draw, and so which tools can ever exist in it. Nothing during the run widens that.
2. **Stages, one skill each.** The first stage is the router skill (`triage`): it reads the evidence and picks a
   procedure. Inside a stage the prompt and tool list never change.
3. **Lines by number.** Every tool output is shown with its record id and numbered lines, and the model cites a line
   as `E2:L5`; code looks it up. That is the only way to cite: a model served on a CPU reads about ten times faster
   than it writes, and a line it retypes is often slightly wrong. Files the task names can be read by code before the
   first turn (`read_first` on an unattended rule).
4. **Checkpoint draws.** To move to another skill the model calls `handoff`, citing the line that calls for it.
   Code checks that the skill is in the quiver and unused, and that the cited line exists and contains one of the
   next skill's triggers. That line and any others the model lists are carried to the next stage. A stage whose calls
   keep failing is told once, then closed: it writes its report from what it has.
5. **Fresh context per stage.** The next stage starts from the core rules, the new skill, the task, the files read
   for it and the verified evidence ledger.
6. **Final report, checked by code.** Any stage ends the run by replying without a tool call. Every Evidence bullet
   must cite a line (`[E2:L5]`); a malicious verdict needs two different lines (per skill; one log line read twice is
   still one); indicators must come from tool output; the skill's sections must be there. Where the skill is
   a decision tree, the report ends with its path (`Path: Q1 yes [E2:L5] -> Q2 no -> S1`): code walks it through the
   tree, checks that every positive answer names a cited record, that the verdict is the end node's, and that each
   question with a `Check:` pattern was answered as the evidence shows. The model gets one turn to fix what is
   listed, and writes only the sections that change: the rest of its report is kept.
7. **Confidence.** High when the report is verified, its path walks the skill's tree to the verdict with no missing
   source on the way, and a second model, given only the raw evidence and the skill's tree, agrees (when the path
   fails, high is out of reach and the second model is not asked). Medium when it is verified but one of those is
   missing; a skill with no decision tree tops out there, because two models can agree on a wrong reading and without
   a tree nothing but models stands behind the verdict. Low otherwise. Low confidence, a path that does not reach the verdict, any disagreement and any scope violation are
   flagged for human review.

Every tool output is recorded as `E1, E2...` with a hash. Tool arguments that name your assets are checked against
`scope.toml` before anything runs; a violation stops the run. Secrets a tool prints are replaced with `$SECRET_n`.

Every stage, tool call, handoff and refusal goes to `state/audit.jsonl`, a hash chain that `audit verify` checks.
Each run's full record and a `findings.json` (verdict, confidence, review flag, cited evidence with hashes,
indicators, skill versions, ATT&CK ids) are written to `state/runs/`, readable only by you.

## What is yours to configure

| File | Decides |
|---|---|
| `operator/core.md` | Rules every stage carries: role, evidence rules, verdicts, report format. |
| `operator/skills/<name>/SKILL.md` | One skill: frontmatter (`name`, `description`, `kind`, `triggers`, `tools`, `min_temperament`, `report_sections`, `version`, `min_evidence`, `attack`) and the procedure. |
| `operator/skills/<name>/notes.md` | Optional short rules appended to that skill. |
| `operator/tools.toml` | The only tools a run can call: fixed commands, no shell, `read` / `change` / `probe` risk, `base = true` for evidence tools offered in every stage. A change tool can name its `undo`, a read tool that checks it worked (`verify`), how long to wait before checking (`settle_seconds`), and whether it is `disruptive`; arguments can carry a `kind` (ip, cidr, host, domain, account, hash, port). |
| `operator/temperament.toml` | Levels, lowest first: allowed risk classes, approval (`auto`, `ask`, `deny`), step, time and stage limits, stance, `review_below`. |
| `operator/scope.toml` | The assets a run may act on (host patterns, networks). Without it, every scope-checked argument is refused. `protect` lists assets no response may ever touch (domain controllers, the model server); loopback, link-local and Fletch's own host and model servers are always protected. |
| `operator/unattended.toml` | Unattended mode: rules that route alerts to runs, the tools each rule may run on its own and their bounds, budgets, expiries, the notifier. |

The starter folder ships a `triage` router, five skills with a decision tree (`fruitshell`, `reverse-shell-relay`,
`ssh-bruteforce`, `aspx-webshell`, `ransomware-llm`), `deception`, the general `ir-malware-host`, and example response
tools that only print what they would do.

### Writing a skill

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

A malicious end node can prescribe its response under the node, by role rather than by value:

```
M1  malicious: a relay to a third party ...
    Respond: block_destination(host=target, address=destination), isolate_host(host=target)
```

A question can say what its yes looks like in the evidence, as a pattern:

```
Q1  Did powershell.exe hold a long-lived outbound connection ...?
    yes -> Q2    no -> Q3    missing -> U1
    Check: Sysmon EventID=3 NetworkConnect Image="[^"]*(?:powershell|pwsh)\.exe"
```

Code holds it against every line the tools returned: a yes with no matching line, or a no with one, is a path
problem. Two models can agree on a wrong reading; a pattern does not. Keep checks to facts a log line settles.

Roles are `target`, `source`, `destination`, `account` and `hash`. Lint checks that each tool is in the skill's
`tools`, is a change or probe with an `undo` and a `verify`, and that every required argument is mapped to a role
whose kind fits the argument's `kind`. Pursuit carries them out, only with values found in verified evidence.

## Upgrading to 0.15

An operator folder made by an earlier version needs a few lines deleted; `fletch skills --lint` names each one:

| In | Delete | Because |
|---|---|---|
| skills | `fallback: ...` | A stage that stalls writes its report. |
| skills | `uses: [...]`, and any skill with `kind: method` | What every skill needs goes in `core.md`, once. |
| `unattended.toml`, `[rule.pursue]` | `order` | Evidence is always preserved before containment. |
| `unattended.toml`, `[rule.pursue]` | `second_key` | Every action needs the second key. |

Then take the new Evidence and Final report sections of `core.md` and step 3 of the `triage` skill from
`fletch/data/operator`: evidence is cited by line number only (`[E2:L5]`), and `record_evidence` is gone. Cases,
journals and audit logs written by 0.13 and 0.14 are read as they are. [DESIGN.md](DESIGN.md#less-harness-015) says why.

## Responsible use

Fletch is for defensive work: investigating logs and hosts you are authorised to look at, and decoys on infrastructure
you own. Lebel decoys listen on `127.0.0.1` unless you change `bind`, serve only static bait, and `lebel lint` refuses
private keys and live-looking credentials; do not put real secrets in a profile. Tools that change anything (blocking
a destination, isolating a host, deploying a decoy) are gated by the temperament and `scope.toml`, and the starter
response tools only print what they would do. Review them before you point Fletch at anything real. Fingerprinting
names tooling, never an actor, and a finding flagged for human review (exit code 4) wants a human.

## Contributing

Bug reports, a failing `fletch doctor`, bench results for a model you tried and new skills are all welcome; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Brand

Logos, icons, favicons, the social preview and mood boards are in [`brand/`](brand), with the rules for using them
and the scripts that generate them. Black on white, one orange point.

## License

MIT
