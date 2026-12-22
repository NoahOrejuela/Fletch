# Incident reports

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

## Framework fingerprinting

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
