---
name: triage
version: 1.0
description: First stage of every run. Read the evidence, then pick the skill whose triggers it shows.
kind: router
---
1. Read the evidence the task names with read_log or search_logs. Read every file it names.
2. Compare what you read with the triggers of the skills listed below. A trigger counts only if it appears in a
   line of tool output, not in the task or in a comment that describes itself.
3. If a skill fits, call handoff: next_skill is that skill, cite is the number of a line containing one of its
   triggers (E2:L5), and evidence lists every other line that bears on the verdict, by number: the next stage
   starts fresh and sees only the lines you carry.
4. If several fit, hand off to the one closest to attacker behaviour you can see (a live connection before a file).
5. If none fits, write the final report yourself. With no positive explanation in the evidence, the verdict is
   suspicious or unknown, never benign.
