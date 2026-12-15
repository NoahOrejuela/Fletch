# Contributing to Fletch

Small, scrappy contributions are welcome: a bug report, a bench result for a model you tried, a fix, a new skill.

## Bug reports

Open an issue with:

- the output of `fletch doctor`
- the command you ran, rerun as `fletch --debug <command>` if it crashed
- your OS, Python version and which model server and model you pointed it at

## Bench results

`fletch bench --trials 3` against a model is the most useful thing you can share: the model and quantisation, the
server and its context size, and the summary it prints (TPR, FPR, routing accuracy, reproducibility). Say if you ran
`--mode static` too.

## Code

```bash
pip install -e .
python -W error::ResourceWarning -m unittest discover -s tests
python -m fletch --operator fletch/data/operator skills --lint
python -m fletch --operator fletch/data/operator tools
```

Those three are what CI runs on Linux, macOS and Windows (Python 3.11 and 3.13). A few ground rules, from
[DESIGN.md](DESIGN.md):

- **Standard library only.** No runtime dependencies; Fletch should stay vendorable into an air-gapped box.
- **Code checks, models do not judge.** Anything a model says that changes what a run may do, or what a report may
  claim, is checked by plain code.
- **Skills are folders.** One `SKILL.md` per skill, strict frontmatter, tools named from `tools.toml`. Run
  `fletch skills --lint` before you open a PR; a new skill is better with a bench scenario in
  `fletch/data/operator/benchmarks/` and, if it is a malicious case, a benign twin.
- **The `brand/` files are generated** by the scripts in `brand/src/`; edit the scripts, not the images.

Keep samples and bait fake: documentation addresses (`203.0.113.0/24`), `.invalid` or `corp.example` hosts, no real
credentials or real victims' data.
