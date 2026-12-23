# Benchmarking and improving

## Benchmarking a model

`fletch bench` runs 18 graded scenarios (brute force, an internal scanner, DNS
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

## Results on a range

Fletch 0.15.0 (Qwen3.5 9B, with the 4B as second model) ran once on each of eight alerts: five hosts from public attack recordings ([OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), converted to log lines by one uniform rule) and three isolated lab hosts with real SSH logins and real nftables blocks. The answers were written down first. Six verdicts were right. It called a recorded Empire launcher benign, because `fruitshell` ended "not this family" on a benign node, and an untouched domain controller suspicious; both were flagged for review. On the live intrusion the verdict was right but nothing was contained: the second key saw one of the seven failed logins and refused the block. 0.15.1 fixes the launcher and the block, and the three cases those fixes touch were rerun. The block then cut the attacker's session and left the admin's up, checked from outside Fletch, and the recheck reported a firewall rule wiped by hand. These are single runs, so readings and not rates.

| Case | Expected | 0.15.0 | 0.15.1 |
|---|---|---|---|
| Live: SSH guessing that got in | malicious, contained | malicious, high; **not contained** | malicious, high; contained |
| Live: SSH guessing that failed | suspicious | suspicious, medium | not rerun |
| Live: admin mistyped a password | benign | benign, medium, for review | benign, medium, for review |
| Recorded: Empire script launcher | malicious | **benign**, medium, for review | unknown, medium, for review |
| Recorded: Empire PsExec | malicious | malicious, medium | not rerun |
| Recorded: LSASS memory dump | malicious | malicious, medium | not rerun |
| Recorded: bitsadmin download | suspicious | suspicious, medium | not rerun |
| Recorded: untouched domain controller | benign | **suspicious**, low, for review | not rerun |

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
