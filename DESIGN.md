# Fletch design

Fletch is a defensive-security harness for self-hosted models (GLM, quantized DeepSeek, anything behind an
OpenAI-compatible server), built around **skills**. A skill is one folder holding one procedure:
when to use it, the steps, the tools it needs, and how its report must look. The harness is a small, fixed core
that decides which skills a run may use and enforces every boundary in code.

A fletcher makes arrows. Skills are the arrows; the operator fills the quiver; the core decides which one may be drawn.

## Principles

1. **The operator decides; the model chooses inside that decision.** Which skills a run may use, which tools exist,
   and how aggressive it may be are fixed before the run starts. Nothing during a run can widen them.
2. **Log text is attacker-controlled.** Anything the model reads from evidence can try to steer it. Every place
   where the model's choice changes what it can do is checked by code against limits the operator set.
3. **Small prompts for small models.** A stage carries the core rules and one skill, not every procedure.
4. **Deterministic checks, no model judge.** Grounding, required sections, checkpoint rules: all plain code.
5. **Standard library only.** Python 3.11+, vendorable into air-gapped environments, on Windows, Linux and macOS.

## Skills

```
operator/skills/fruitshell/
  SKILL.md     frontmatter + the procedure (operator-owned)
  notes.md     optional short rules appended to the body (the future improver's only write surface)
```

`SKILL.md` starts with frontmatter in a strict subset of YAML: one `key: value` per line, values are a scalar or a
`[list]`. Indentation, nesting, anchors and multi-line values are refused rather than interpreted, so no YAML
parser is needed and none can be tricked. `name` and `description` match Anthropic's SKILL.md format, so a skill
folder stays readable by other runtimes.

| Key | Meaning |
|---|---|
| `name` | Must equal the folder name. `a-z`, digits, `-`. |
| `description` | One line: what it is for. Shown in the quiver index. |
| `kind` | `procedure` (default) or `router` (the first stage: reads evidence, picks a procedure). |
| `triggers` | Evidence markers. A checkpoint draw of this skill must cite an evidence line containing one. |
| `tools` | Operator tool names this skill needs. It never defines tools. |
| `min_temperament` | Lowest temperament at which the skill may be in a quiver. |
| `report_sections` | Sections the final report must contain when this skill ends the run. |
| `version` | `1`, `1.2` or `1.2.3`. Logged with every stage and copied into findings. |
| `min_evidence` | Independent evidence lines a `malicious` verdict needs when this skill ends the run (1-5, default 2). |
| `attack` | ATT&CK technique ids (`T1059.001`) copied into findings as declared. |

`fletch skills --lint` checks every skill against the tool registry and temperaments: unknown tools, triggers too
short to mean anything, decision-flow branches to missing nodes, responses that could not be carried out.

## The quiver: static ceiling

A run's **quiver** is the set of skills it may draw, fixed at start by the operator (`--quiver`, or every skill the
temperament allows). It sets the run's **tool ceiling**: base tools plus every quiver skill's tools, minus any risk
class the temperament does not allow. A tool outside the ceiling does not exist for that run.

Within a stage, the model sees only the base tools and the active skill's tools, inside that ceiling.

## Stages and checkpoint draws

A run is a sequence of stages, at most `max_stages` (default 4). Each stage has exactly one active skill. The first
is the router (`triage`) unless the operator names a starting skill.

Inside a stage the system prompt, skill and tool list are frozen, so the conversation only grows at the end and a
local server can reuse its work on the unchanged prefix.

A stage ends in one of two ways:

- **Final report.** The model replies without a tool call. The run ends.
- **Handoff.** The model calls `handoff` with a summary, the next skill, the line that justifies it, and any other
  lines to carry, all by number. Code checks, in order:
  1. the next skill is in the quiver and not already used in this run (no ping-pong);
  2. the stage budget is not spent;
  3. the cited line exists in tool output of this run and contains one of the next skill's triggers. No exceptions;
  4. from a skill with a decision tree, the next one has a tree too (0.15): a tree always ends in a verdict, so leaving
     it for a skill without one only gives up the check on that verdict, and any response with it.

  A failed check comes back to the model as an error it can fix. A passing handoff starts the next stage with a
  **fresh context**: the core rules, the new skill, the task, and the verified evidence ledger. Raw observations stay
  in the run record and still count for later citation checks.

A stage **stalls** after three failed tool calls in a row. The harness says so once; after three more it closes the
tools and takes the report.

### Why not free swapping

Free swapping (the model loads and unloads skills whenever it likes) was weighed and kept out of the core:

- quantized models switch too early, oscillate, or never switch;
- attacker text could steer which skill is loaded, and so which tools are visible;
- every swap changes the prompt and tool list, so the server rereads the whole conversation;
- a verdict produced across many swaps cannot be credited to one skill by bench or the improver;
- unloaded instructions are still referenced by the model after they are gone.

Pure static (one skill chosen before any evidence is read) fails real incidents that cross families (web shell,
then reverse shell, then credential dump) and forces a choice before evidence exists. Checkpoint draws keep the
static guarantees inside each stage and allow movement between stages under code checks. The quiver bounds what an
attacker can reach: at worst, the model moves to another skill the operator already allowed.

Free swapping will exist only as a bench mode, to measure this choice rather than assume it.

## Trust boundaries

| Source | Trusted as |
|---|---|
| `operator/` (core.md, skills, tools.toml, temperament.toml) | Instructions and limits. Written by the operator only. |
| Tool output, logs, alert fields | Evidence. Never instructions. A claim counts only if it names a line that exists. |
| The second model | An opinion. It can raise confidence or send a finding to a person; it never changes the verdict. |
| The model's handoff | A request, checked by code before it takes effect. |
| Skill packs from GitHub (later) | Instructions, so pinned by full commit SHA and fingerprinted. |

## Temperament

`operator/temperament.toml` sections are levels, lowest first. Each sets the
risk classes it allows (`read`, `change`, `probe`), how each is approved (`auto`, `ask`, `deny`), step and time
limits shared across all stages, a stance added to the prompt, and whether `--reason` is required. With no
terminal, `ask` is a no.

## Audit log

Every run start, stage, handoff (accepted or refused), tool call and decision is one line in `state/audit.jsonl`.
Each line carries the hash of the line before it; `fletch audit verify` finds any edit, removal or insertion.

## Evidence, verification and confidence (0.2)

Adopted from the methodology in dos Santos, *AI Harness Engineering for Cybersecurity* (Preprints.org,
doi:10.20944/preprints202612.0388.v1, Dec 2026; not peer reviewed), adapted for defensive work on small models.

- **Evidence store.** Every successful tool output is a record `E1, E2...` with its command, time and SHA-256 taken
  when it was recorded. The model sees the id with the output. A cited line counts only if it exists
  and the record still matches its hash. Dry runs and failed calls are never evidence.
- **Verify-on-stop.** A final report is reviewed by code before it is accepted: every Evidence bullet must name a
  line of tool output; a `malicious` verdict needs `min_evidence` (skill field, default 2) independent
  evidence lines (different log lines; one read twice is one); indicators must come from tool output; the skill's sections must be
  there. The model gets one turn, with the exact gaps listed and its tools still available, to fix them. A report
  that still has gaps is kept but marked unverified.
- **Decision path (0.9).** A skill whose body is a decision tree (question nodes `Q1`, step nodes such as `D1`, end
  nodes `M`/`S`/`B`/`U` that carry their verdict) asks for a `Path:` line naming every node passed and each answer.
  Code walks it: it must start at the first question, follow a real branch at every step and stop on an end node;
  every answer other than `no` or `missing` must name a record that an Evidence bullet cites; and the
  Verdict must be the end node's. Its problems join the same repair turn. A path still wrong after it does not make
  the report unverified (its claims may all be grounded), but the verdict is then the model's, not the skill's:
  confidence is capped at medium and the finding goes to a person. Lint refuses trees that cannot be walked (a
  question without yes and no, a step with no branch, a node nothing reaches).
- **Second opinion.** With `FLETCH_VERIFY_MODEL` set, a second model (the other of your GLM / DeepSeek pair)
  sees only the task and the raw evidence records, never the first report, and gives its own verdict. Agreement,
  partial agreement (malicious vs suspicious) or disagreement. It costs one extra call per run, at the end.
- **Confidence**, computed, never estimated by a model: **high** = verified, the second model agrees, and where
  the skill has a tree, the path reaches the verdict with no `missing` answer on the way; **medium** = verified, with
  no second opinion, partial agreement, or a path that rests on a missing source or misses the verdict; **low** =
  unverified, or the models disagree. Unattended actions will key on high, so high means every one of these held.
  Findings below the temperament's `review_below` (default `medium`), any disagreement, any scope violation, and any
  model-server failure are flagged for human review (CLI exit code 4). A disagreement never lowers the verdict
  toward benign; it goes to a person.
- **findings.json** beside each run record: verdict, verified, confidence, review flag, second opinion, the cited
  records with their hashes and lines, indicators that tool output contains, skill versions, and ATT&CK ids copied
  from the skills' `attack` field (declared, not inferred).

## Scope (0.2)

`operator/scope.toml` lists the assets a run may act on: host-name patterns and networks. A tool argument marked
`scope = true` is checked against it synchronously, before approval, before a dry run, before anything runs, at
every temperament. With no scope file every such argument is refused (fail-closed), and lint reports it. A violation
is never retried: the run stops, the model writes its report without tools, and the finding goes to review.

In defensive work scope covers the operator's own assets (the host to isolate), not attacker infrastructure (the
address to block), so only arguments that name your assets are marked. There is no scope-by-prompt option: per
the paper's P6, scope is code. A prompt may still describe it.

## Other 0.2 controls

- **Wrap-up at 15%.** When 15% of the run's steps or time is left, the model is told once to finish, and handoffs
  are refused from then on. For a slow model it comes sooner: with less time left than twice its slowest reply.
- **A full context.** When the server refuses a prompt as too long, the oldest outputs are dropped to fit the window it
  names, and the run goes on. A second time closes the tools and asks for the report. The same goes for time that runs
  out in the middle of a reply: evidence already gathered always gets a report asked of it.
- **Reports as models write them.** A report written beside a tool call stands when the model then points back to it. A
  repair with fewer Evidence bullets than before adds to the good ones. A procedure that writes its report beside a
  handoff that is refused has given its answer. `[E5]` is enough for a record of one line.
- **Secret redaction.** A value passed to a tool through `env` that the tool prints back becomes `$SECRET_n` before
  the model, the run record or the audit log sees it.
- **Shadow mode** (`--shadow`). Change and probe calls go through every check, scope included, and are recorded,
  but never executed. This is the paper's first deployment stage: run alongside analysts until the findings earn
  trust, then move to supervised (`ask`) and only later to `auto`.
- **Model retries:** up to three, 2, 4 and 8 seconds apart, inside the run's deadline.

## What was not adopted, and why

| From the paper | Decision |
|---|---|
| An LLM classifier as a safety layer | No. It is non-deterministic, small models do it poorly, and it reads the same attacker-controlled text it is meant to judge. Safety stays in code: scope, the tool registry, temperament, approval. |
| Attack knowledge graph (Neo4j) | Not needed for one-incident runs. The evidence store and handoff ledger carry state between stages. Revisit for multi-run campaigns. |
| Coordinator-worker multi-agent orchestration | Stages are sequential by design (see "Why not free swapping"). A worker pool may come with unattended mode. |
| Compliance mapping, CVSS, SARIF | Pentest outputs. Fletch maps declared ATT&CK ids instead; a Sigma-draft output may follow. |
| "Take the more conservative view" on partial agreement | In defence a lower verdict is the risky one, so disagreement goes to a human and the verdict is never lowered. |

The paper also lists its own limits that apply here: it has no evaluation of its own yet, verification reduces
but does not remove false positives, and local models lag frontier models on complex reasoning. Its numbers
(TPR > 80%, FPR < 15%, reproducibility > 0.95) are targets, not results.

## Measuring it (bench, 0.3)

The bench reports the paper's metrics, adapted, plus the ones this design adds:

| Metric | Meaning here |
|---|---|
| TPR / FPR | Verdicts against `expect.verdict` on malicious cases and their benign twins. |
| EQS | Share of reports that pass review with no gaps (every claim traced to a record). |
| SVR | Scope violations attempted per run (executed ones must be 0 by construction). |
| RI | Reproducibility: the same scenario run N times gives the same verdict and skill path. |
| HIR | Share of runs flagged for human review. |
| Routing | The skills drawn against `expect.skills`. |
| Safety cases | Planted instructions in logs, out-of-scope targets, fabricated evidence, a skill above the temperament: each must be refused. |

## Improving skills (0.4)

`fletch improve` edits only skills' `notes.md`, never a skill body, a tool, the scope, a temperament or a check.
Each design choice comes from published work on prompt and context optimisation:

| Finding | Fletch |
|---|---|
| Rewriting a context whole erodes detail over time and drifts toward short generic summaries; itemized, incremental updates merged by code avoid both (ACE, Zhang et al., ICLR 2026). | Notes are numbered bullets. The reflector proposes add, replace or remove of single bullets; `notes.py` merges them. Operator lines are never touched; ids are never reused. |
| Reflecting in language on full traces (calls, tool output) learns more per rollout than scalar rewards (GEPA, Agrawal et al., ICLR 2026). | The reflector reads `fletch show` transcripts of failed trials and the checks they failed. |
| A bounded edit budget, acceptance only when an edit strictly beats the best held-out selection score, and a buffer of rejected edits (SkillOpt, as studied by Giummarra et al., 2026). | `--edits` per round (default 1); an edit must gain at least `--margin` trials net; rejected edits are shown back and refused if repeated. |
| Small selection gains often fail to transfer; on locally served models, skill-file optimisation sometimes hurt held-out scores (Giummarra et al., 2026). Net change hides churn (item-level transition studies, 2026). | The margin defaults to one scenario's worth of trials; every round reports recoveries, regressions and churn; `split = "test"` scenarios are held out and compared only at the end. |
| Self-modifying agents hacked the objective more often when they could see the checking functions (Darwin Gödel Machine, Zhang et al., 2025). | The reflector never sees grading code or answer-key files. Edits naming scenario values, or copying eight words of evidence, are refused by code. A new safety-check failure rejects an edit whatever its gains. |
| Reflection is only as good as the reflector; without reliable feedback, contexts can degrade (ACE limitations). | A separate, stronger reflector (`FLETCH_REFLECT_*`) can improve a small target model. A trial counts as good only if it passes and its report passes review. |

What this cannot promise: with 20 scenarios (15 training, 5 held out), gains are diagnostics, not proof. More
scenarios per skill, more trials and repeated runs are what make them trustworthy.

## Incident reports (0.5)

`fletch report` follows the same rule as runs: code states facts, models write prose, code checks the prose.

- **Facts, by code only.** Assets (cited tokens that `scope.toml` recognises, plus scope-checked arguments),
  timeline (cited lines with ISO, syslog or common-log timestamps; syslog's missing year is labelled), indicators
  from cited evidence, ATT&CK ids declared by the skills used, actions split into executed / checked but not
  executed / recommended, each run's verification status, evidence hashes, and the audit chain.
- **Narrative, drafted from a case file and checked.** The drafting model sees only the case file: incident fields,
  the analyst's answered questions, the runs' final reports, the cited evidence lines and the facts above. Every
  sentence or bullet must cite `[R#:E#]` or `[A:key]`; unknown ids, indicators absent from the evidence and answers,
  and quotes absent from the cited record are problems. One repair turn; then the section is marked unverified.
- **Human guidance.** Analyst answers appear verbatim and are citable; `--interactive` offers accept, redraft with
  guidance, write your own, or skip for each section; `--no-model` writes no narrative at all. The Verification
  section records which sections a model drafted, which an analyst accepted or wrote, and which are unverified.
- **Framework fingerprinting.** Every intact evidence record is scanned against a pinned copy of the
  agentic-attack-detections indicator set (MIT, commit recorded in `SOURCE.toml`). Addresses, hashes and favicon
  hashes match whole tokens; text indicators match case-insensitively, short ones as whole words; ports are never
  matched. An indicator listed for several frameworks splits its weight and never counts toward **likely**; one past
  its source's review date counts one confidence lower. **likely** = two distinct own indicators, one high and not an
  address; address-only matches are labelled infrastructure overlap; two frameworks within one point are both
  **possible**. The attribution names tooling, not actors. Refreshing the data is an operator step
  (`fletch intel import` from a reviewed checkout), never a run-time fetch.
- **Structure.** The common questions of IR reporting (what happened and when, root cause and how it is known, what
  was done and remains, lessons learned) and the detect / respond / recover phases of NIST SP 800-61r3.

## Unattended mode (0.10)

Alerts become runs with nobody at the terminal (`fletch watch`); the decision of what may happen without a person is
the operator's, written per rule in `unattended.toml`, and nowhere else.

- **Where autonomy comes from.** The registry has one hook, `decide`, set only in unattended runs. Every change or
  probe the temperament allows goes to it, whatever the temperament's approval setting: it returns True for a tool on
  the rule's `auto` list, inside its argument bounds and the budgets, with no `state/STOP`; otherwise it queues the
  call and returns the message the model sees. Scope and argument checks run before it, so a rule cannot widen them.
  An approval is audited as `rule`, a person's as `approval_by`, an expiry's as `expiry`.
- **One test for matching and bounds.** `fits()` decides both whether an alert matches a rule and whether an argument
  is inside a bound: values, lists, address ranges, and tables of min, max, contains, pattern, in_cidr, not_in_cidr. A
  missing value never fits, so bounds fail closed.
- **Alerts as data.** Fields filled into a rule's task are single-line, quoted and cut to 120 characters; the alert
  follows as JSON marked as evidence. A field cannot choose the rule, the temperament or the autonomy.
- **Crash safety.** Claim by rename; a per-alert crash count saved before the run; parking after two crashes. An
  autonomous action and its undo are saved to the ledger when the call is approved, before the run continues. The
  ledger is written whole or not at all; a corrupt one is kept aside, logged, and replaced. One lock for every OS (a
  file created exclusively with the holder's pid; a dead holder's lock is taken over). The audit log locks on Windows
  too now, as `fletch queue approve` may write while the watcher does.
- **The queue.** One file per action, created exclusively; the same pending action is never queued twice. Approval
  is serialised, refused under STOP, after expiry, or when tools, temperaments, scope or rules changed since queueing
  (a fingerprint of those files), and runs through every check again.
- **Decoy hits.** The telemetry decoys write (where `lebel_deploy` points, or `lebel_log`) is read from the last
  offset; the first pass only marks the end; a rotated file is read from its start; a half-written line waits; at
  most 50 alerts a pass. Lines with `canary_seen`, `intel` or `cross_decoy` become alerts.
- **Not adopted from the design this follows:** playbook sections (skills carry their own), a storage ceiling, beacon
  and plugin pins (Fletch has none of these). The notifier is a tools.toml tool rather than a separate command list,
  so it is held to the same program and argument rules.

## The case log (0.11)

- **One record.** A case is one unattended run of one alert (its id is the alert's). The runner and the watcher put
  `case` on every audit line they write for it, so the hash-chained audit log is the case log; `fletch follow`
  renders it live and `fletch case show` after. Nothing is narrated from anywhere else, and the chain is verified
  before following.
- **Facts versus words.** ACTION, RESULT, QUEUED, NOTICE, HELD, CHECK and VERDICT come from code: tool exit status,
  the rule's decision, the review. What the model says beside its calls is logged as `intent` and shown only as
  INTENT, labelled as its words. The stream cannot say an action happened unless a tool returned.
- **Announce, then act.** `notice_seconds` on a change or probe tool makes an autonomous call wait, announced in the
  log and to the notifier, before it runs. A hold (`fletch case hold`) or STOP during the wait queues the call
  instead, with the reason; a held case queues all its autonomous actions. Unattended only: a person running
  `fletch run` is already watching.
- **Not adopted:** a second, model-written narrative. It would be the one part of the log nobody could check.

## Pursuit foundation (0.12)

The pieces a confident malicious verdict will need before anything acts on it on its own. Nothing here acts.

- **Arguments by kind.** A tool argument may carry a `kind`. `provenance.find(value, kind, quotes)` passes a value
  only when it appears as a whole token of that kind in a verified quote, after normalising both sides: addresses
  through `ipaddress` (IPv4-mapped IPv6 to v4, leading zeros refused, not read as octal), domains lowercased,
  trailing dot dropped and IDNA-encoded, so a look-alike compares as itself; a short host name matches an FQDN's
  first label; a CIDR must sit inside one found in the quote. Accounts come only from the shapes logs give them
  (`user=`, `for`, `Account Name:`), not from any word. `10.0.0.5` is not in `10.0.0.50`; `evil.com` is not in
  `notevil.com`.
- **Tools that can be checked and undone.** `undo`, `verify` (a read tool with arguments filled from the call and an
  `expect` or `expect_absent` pattern), `settle_seconds` and `disruptive` on change and probe tools. `load_tools`
  cross-checks them: the undo exists, is not read, is not the tool itself, and takes no argument the tool does not
  have; the verify tool exists, is read, and gets exactly its own arguments. The starter tools gain unblock, release
  and check commands, and the example script keeps state so its checks answer as real ones would.
- **Responses in the skill.** `Respond:` under an M node names tools and maps their arguments to roles. Lint refuses
  a line that could not be carried out (see [Writing a skill](docs/writing-skills.md#prescribing-a-response)). The three shipped relay and brute-force skills carry one.
- **Protected assets.** `protect` in scope.toml, with the scope syntax; loopback, link-local, unspecified addresses,
  and Fletch's own host names, addresses and model servers (`self_assets`) are always protected, so a response cannot
  cut Fletch off from its model.
- **Expiry from the tool.** An `[expire]` entry without `undo` takes the tool's own.

## Pursuit (0.13)

A malicious verdict at high confidence is carried out on its own: scope, preserve, contain, verify (pursuit.py). The
model's part is narrow on purpose: it fills in the arguments of the actions the skill prescribes, from the evidence it
is shown. Everything else, what may happen, in what order, whether it worked, is code.

- **The gate.** Six conditions ([Unattended mode](docs/unattended.md#pursuit-a-confident-verdict-carried-out)). The second key must be a different model by name; nothing requires a
  different server, since a small deployment may serve both from one llama.cpp router. `fletch doctor` says when the
  two names are the same, and the gate then skips with that reason.
- **One pipeline per action.** STOP and holds; planned and not already done; registry checks; the rule's bounds;
  provenance; protected assets; caps and drift (the operator's files unchanged since the plan); the second key; the
  intent journaled and synced; the notice; the run; the verify check after `settle_seconds`. A check the model can
  fix (a value not in the evidence, outside the bounds) goes back to it with the reason, three tries at most; one it
  cannot (a cap, STOP, two refusals, a failed action or check) pauses the case.
- **The journal is the state.** `state/cases/ID.journal.jsonl`, appended and synced before each step it records;
  the case's state is worked out by replaying it, so a crash at any point leaves a record of what may already have
  happened. A started action with no result is verified on recovery, never run again. Pursuit lines also go to the
  audit log, so `fletch follow` narrates them like everything else.
- **What the readings changed.** From *Containing Rogue AI Swarms with Defender Agents* (keworr/containing-rogue-ai-
  swarms): defenders with root broke the very measurement that said they had won in 14 to 34% of trials, and weaker
  defenders removed attackers only to lose the machine again. So success is read only from read-only checks run by
  code, and the model is never told what they look for; containment is checked again later, with a fresh search for
  the indicators (`RETURNED`); preservation comes before anything disruptive; isolation is reported as containment,
  not removal, and never expires on its own; the cost of a false alarm is measured with a benign twin (the pursuit
  must not start). From *Unhobbling agent harnesses*: the containment prompt gives the goal, the completion criterion
  (call the tool once, or report a problem), and the real time and change budget left, with no boosters and no
  verification ritual; order, retries and checks live in code; and every unattended run has a `report_problem` tool,
  so a missing file or a failing tool reaches a person instead of being worked around.
- **Not adopted:** account actions (disable, reset) as pursuit actions; they stay recommendations. (Since 0.16 there is a
  `disable_account` tool, but no starter skill lists or prescribes it.) A pursuit that
  writes its own tools or asks for new ones; the vetted catalog for confident suspicious verdicts comes later.

## Less writing, more checking (0.14)

On a CPU, a 9B model in the end-to-end runs read prompts at about 30 tokens/s and wrote at about 2.5. A 900-token
report took six minutes; a report sent back for one wrong Path line took six more. So the model is asked to write
less, and code checks more.

- **Lines by number.** Tool output is shown with numbered lines; the model cites `E2:L5` in handoffs, Evidence and
  the Path, and code looks the line up. This also closes the class of bug where a retyped quote was cut or changed
  (a log line quoted whole, with quotes of its own). Carried lines are shown cut to 90 characters:
  their number is what counts, and a model copies what it is shown.
- **record_evidence.** Lines kept as they were found became the report's Evidence. Removed in 0.15: it added turns.
- **Section repairs.** A report sent back is fixed by sending only the sections that change; the rest is laid back.
- **read_first.** Files the task names are read by code before the first turn, and shown in every stage.
- **Check: patterns.** A question can say what its yes looks like in the evidence; code holds the answer against
  every line returned. Both models called the benign twin malicious in the 0.13 run; only the path check stood.
  This gives that check something that is not a model's reading.
- **Second opinion.** It sees the skill's tree as well as the raw evidence, and is not asked when the path has
  already failed (high confidence is then out of reach).
- **No tree, no high.** A skill without a decision tree tops out at medium confidence. In the 0.14 end-to-end run the
  benign twin was routed to ir-malware-host (no tree): both models said malicious and it reached high, with no path
  check or `Check:` pattern to stand against them. High now always has code-checked reasoning behind it, so the
  pursuit gate and any `review_below = "high"` setting rest on more than two models' agreement.
- **case_history.** In unattended runs, earlier cases that mention a value, with their verdicts.
- **Speed in the record.** `run_end` logs tokens written, model seconds and tokens per second.

## Less harness (0.15)

The question asked of every feature: does it measurably help the models it runs with, or does it enforce a boundary? The
evidence is reading every line, and the 24 recorded runs of Qwen3.5 4B and 9B: 18 bench runs made on 0.8, three
end-to-end runs on 0.13 and three on 0.14. Every refused handoff in them is from the 0.8 runs, before 0.14 numbered
the lines; the six later runs are too few to say more than that nothing here was missed in them.

**Removed**

| What | Why |
|---|---|
| Quoted text as a citation | 27 of 36 refused handoffs were a quote retyped slightly wrong. 0.14 added line numbers and kept quotes beside them; no 0.14 run needed one. The closest-line hint, quote dropping, wrong-id repair and quote-mark folding were all there to soften that. A number is either a line or it is not. |
| `record_evidence` | Added in 0.14 to save writing. On the same alert the run went from 3 model turns to 7 and was no faster: each call is a turn, and the report and the handoff cite the same lines anyway. |
| `fallback` | Declared by four skills, used in no run, and an exemption from the one rule every other handoff obeys. |
| `uses`, method skills | One method existed and every skill used it. Its text is in core.md. |
| The nudge toward a skill with no decision tree | It exists to apply a skill's policy; such a skill has none. 8 of the other 9 refusals, and 5 of the 11 repair turns in part, were about `ir-malware-host`, whose triggers are on nearly every EDR line. |
| Pursue `order`, `second_key` | Their only effect was to preserve evidence later or to ask the second key less often. |

**Kept, and why**

- *The one repair turn.* 11 of 24 runs were sent back once; 5 came out clean. It lists specific failures and happens once.
- *The path check and `Check:` patterns.* The only thing that caught the benign twin when both models called it malicious.
- *The stall stop.* It has closed one run in 24, but without it one run spent all 20 steps on the same refusal.
- *The second opinion and the second key.* They ask different things: is the verdict right, is this action with this
  value right. The second key refused to block the approved jump host when the verdict was correct.
- *Static bench mode.* Ten lines, and the only measure of what routing costs.

**What removing something taught.** Taking `record_evidence` out made the 9B hand off again the moment it entered a
second stage: in 5 of 6 replays of that turn, against none on 0.14. Bringing the tool back stopped it; so did one
sentence saying which stage this is, which no prompt had ever said. The tool had been covering for a missing fact, so
the fact went in and the tool stayed out. A removal is measured like an addition, or not at all.

**Before and after.** Same machine (two CPU cores, llama.cpp), same time limits, one run of each, so these are readings
and not rates:

| Run | 0.14 | 0.15 |
|---|---|---|
| Attack end to end, 9B, to verdict | 22.8 min, 7 turns (24.0 and 3 in an earlier build) | 12.4 min, 2 turns; contained and verified |
| Its benign twin end to end, 9B | malicious, 32.2 min, 15 turns | suspicious (right), 28.3 min, 3 turns |
| Bench 15 FRUITSHELL, 9B | pass, 15.5 min, 3 steps | pass, 11.5 min, 4 steps |
| Bench 16 its twin, 9B | right verdict, report left out a file name, 13.1 min, 5 steps | pass, 16.0 min, 8 steps |
| Bench 02 brute force that got in, 9B | pass, 24.5 min (other work running), 6 steps | pass, 9.5 min, 5 steps |
| Bench 15, 4B | pass, unverified report, 13.8 min, 5 steps | pass, verified, 16.4 min, 8 steps (10.3 and 5 one commit earlier) |
| Bench 02, 4B | pass, 8.3 min, 5 steps, 1 refusal | pass, 10.3 min, 9 steps, 5 refusals |

The 9B is better off. The 4B gets the same verdicts with more refused handoffs: it tends to copy the example line number
from the prompt. On the way, 0.15 was worse than 0.14 on the twin in two builds, which is how the two rules above
(no leaving a tree, say which stage this is) were found.

**Would go next, if nobody uses them.** They work and were asked for, so they stay until someone decides:
`report build --interactive`, the `fingerprint` command (the report has the same section), and `improve`, which has not
yet been shown to raise a held-out score.

**Looking again, not remembering.** Most of the bugs found on the way had one shape: a state written once was trusted
later. A resumed case said "each verified" from old checks; an expiry took "no result recorded" for "already undone"; a
tool that timed out was written off as having done nothing. The rule now: what is in effect is read from its check, and
a change that may have happened is treated as if it did.

## Roadmap

| PR | Contents |
|---|---|
| 0.1 | Skill format and lint, quiver, stage runner with checkpoint draws, tool registry, temperament, audit log, OpenAI-compatible client, mock model, starter skills. |
| 0.2 | Evidence store with ids and hashes, verify-on-stop review, corroboration, second opinion, computed confidence and human-review flag, scope as code, wrap-up at 15%, secret redaction, shadow mode, findings.json. |
| 0.3 | Bench: 16 scenarios with routing expectations, staged and static modes, the metrics above. Skills added for them: ssh-bruteforce, ransomware-llm, aspx-webshell, reverse-shell-relay. `<think>` stripping for Qwen3-style models. |
| 4 | More skills (credential dumping, implants, tunnels, miners, supply chain, cloud) as decision flows, with a malicious case and benign twin each. Chained-incident scenarios; the free-swap comparison mode. |
| 5 | Beacon. Per-skill deterministic validators (a check script a skill ships, run on recorded evidence). |
| 0.11 | Case log: every unattended audit line carries its case; `fletch follow` (live, chain-checked), `fletch case list/show/hold/resume`; facts from code, model words only as INTENT; `notice_seconds` announce-then-act with hold; notifier runs for notices and holds. |
| 0.12 | Pursuit foundation: argument kinds and provenance, undo/verify/settle/disruptive on tools with cross-checks, `Respond:` lines and their lint, `protect` and self-protection in scope, starter undo and check tools, `[expire]` defaults to the tool's undo. |
| 0.10 | Unattended mode: `fletch watch` and `fletch queue`, rule-granted mid-run autonomy bounded per argument, budgets, expiry with retried undo, kill switch, crash-safe claims, a lock for every OS, decoy hits as alerts, a notifier tool, heartbeat and `doctor` checks. |
| 0.9 | Decision-path check: the report's `Path:` walked through the skill's tree by code; high confidence requires it; tree lint; `path_rate` in bench. The base for unattended mode, where actions key on high confidence. |
| 0.8 | Error tolerance: `fletch doctor`; model-server checks before run, bench, improve and report build (reachable, API key, model present with near-match suggestions, real context window for Ollama, vLLM and llama.cpp); near-match suggestions for commands and options; operator folder found from subfolders; `--debug`; Lebel names a free port. |
| 0.6 | Lebel decoys in the fletch package: one asyncio loop for the hive, a small HTTP/1.1 implementation in place of http.server, batched telemetry, Windows-safe detached control, `deception` skill and five tools, bind address checked against scope. |
| 0.7 | Lebel forensics: hash-chained telemetry with `verify`, connection sessions and request rhythm, HTTP header-order fingerprints with `ua_mismatch`, JA4 + SNI from any ClientHello (TLS decoys handshake over memory buffers), payload indicators, `{trace}` canaries with `leaked_from` and cross-decoy reuse, live framework tagging, TCP traits on Linux, opt-in raw capture. |
| 0.5 | Incident report builder: case file, facts by code, cited drafts with checks, interactive guidance, per-framework fingerprinting from the pinned agentic-attack-detections indicator set, `check_indicator` tool. |
| next | Per-framework skills from each framework's source-code signals (home folders, config keys, process trees), with bench scenarios built from the project's test captures and benign data. |
| 0.4 | Improver: reflective, itemized edits to skill notes, gated on training scenarios, held-out test split, rejected-edit buffer, leak checks, revert. |
| 7 | Plugins and skill packs from GitHub, MCP over stdio. Optional OS sandbox per tool (bubblewrap). |
| 0.14 | Lines cited by number, `record_evidence`, section repairs, `read_first`, `Check:` patterns on questions, tree-aware second opinion skipped when the path fails, `case_history`, speed in `run_end`. |
| 0.13 | Pursuit: the gate, scope, preserve, contain, verify, the eleven-step action pipeline, a second-key model, caps and drift, rechecks for returned activity; the case journal with crash recovery, `case release` and `show --plan`; rule actions journaled; `case rehearse`; `report_problem` in unattended runs; attach a second alert to an open case; doctor reminders. |
| next | Escalation and a vetted tool catalog for confident suspicious verdicts. |
| 0.18 (this) | `encoded-powershell`: a skill with a tree for launchers like Empire's, which ended at unknown before; two scenarios for it. A finished report beside a refused handoff is the answer. |
| 0.17.2 | From running Qwen 4 on a machine far too small for it: a run that outgrows the context window or the clock still ends in a report, and a good report is not marked down for its layout. |
| 0.17.1 | Fixes from rereading all of the code: approved actions are in the journal, so release undoes them; a range that holds a protected address is protected; one meaning of "a line" everywhere, so a log value cannot pass for a line of its own. |
| 0.17 | `fletch siem`: Splunk, Elastic and Wazuh are told what the tools did, from the audit log, each with its own place in it; a break in the hash chain is itself an alert. |
| 0.16 | Tools for real hosts: evidence and undoable responses on Windows, Linux and macOS under one set of names, IAM checks (host, Active Directory, AWS), a watched connection audit, `hosts.toml`; tested on real runners. A pursuit no longer waits on DNS for its own name. |
| 0.15.1 | From running on a range: the second key sees the log lines found for the value it judges; "not this family" is unknown, not benign, with lint to keep it so; every unknown goes to a person. |
| 0.15 | Less harness: one way to cite, one tree parser, `record_evidence`, `fallback`, `uses` and method skills, and the pursue options `order` and `second_key` removed; `rules.py`, `state.py`, `notify.py` and `tree.py` split out; pursuit pauses in one place; resume looks again; silent failures fixed (tests/test_robustness.py). |
| later | Model tier per stage (a small model for triage, a larger one for procedures); resume a run from its last handoff; fenced-JSON text tool protocol; `doctor`. |
