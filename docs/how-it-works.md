# How a run works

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
   missing; a skill with no decision tree tops out there, because two models can agree on a wrong reading and without a
   tree nothing but models stands behind the verdict. Low otherwise. Low confidence, a path that does not reach the
   verdict, any disagreement and any scope violation are flagged for human review.

Every tool output is recorded as `E1, E2...` with a hash. Tool arguments that name your assets are checked against
`scope.toml` before anything runs; a violation stops the run. Secrets a tool prints are replaced with `$SECRET_n`.

Every stage, tool call, handoff and refusal goes to `state/audit.jsonl`, a hash chain that `audit verify` checks.
Each run's full record and a `findings.json` (verdict, confidence, review flag, cited evidence with hashes,
indicators, skill versions, ATT&CK ids) are written to `state/runs/`, readable only by you.
