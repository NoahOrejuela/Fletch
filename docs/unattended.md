# Unattended mode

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

## Following a case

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

## Pursuit: a confident verdict, carried out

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
  same planning and checking on real alerts, then queues each action for `fletch queue approve`. An approved
  action is checked, reminded about and released like one a pursuit ran itself.
- **Crash safety.** The journal (`state/cases/ID.journal.jsonl`) records each action's intent before it runs. An
  action that started and never finished is checked with its verify tool on the next pass, never run again; if the
  check cannot tell, the case pauses, and release still covers the action. The same goes for a tool that fails or runs
  out of time: its check says whether it worked all the same.
