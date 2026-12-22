# Getting started

## Requirements

- Python 3.11 or newer. Nothing else to install.
- For `run`, `bench`, `improve` and `report build`: a model behind an OpenAI-compatible server (llama.cpp's
  `llama-server`, Ollama, vLLM, SGLang...). There is a worked Ollama path for a small model in
  [Small models](#small-models).
- For everything else (`init`, `skills`, `tools`, `fingerprint`, `lebel`): no model at all.

## Windows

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

## Small models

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

## Troubleshooting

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
