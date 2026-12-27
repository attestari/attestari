# Contributing to Attestari

Thanks for your interest! Attestari is the **auditable memory layer for AI agents** —
event-sourced, bi-temporal, with provable deletion and a tamper-evident audit
chain. New to the codebase? Read [LEARN.md](LEARN.md) — it explains the whole
design from scratch.

## Dev setup

```bash
git clone https://github.com/attestari/attestari && cd attestari
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,postgres,server,crypto,anthropic,embeddings]"

# Postgres (for the durable-store tests) — optional:
ATTESTARI_PG_PORT=5433 docker compose up -d
export ATTESTARI_DATABASE_URL=postgresql://attestari:attestari@localhost:5433/attestari
```

## Run the checks

```bash
python examples/spike.py        # the zero-dependency end-to-end loop
python -m pytest -q             # the test suite
ruff check . && mypy            # lint and types
python -m eval.harness          # quality baseline
python -m eval.bench --engine memory   # retrieval latency
```

The de-risking spike runs with **zero dependencies** — keep it that way (the core
engine must never require Postgres, an LLM, or a model download).

## The shape of the code

Everything swappable is a **port** (a `Protocol`) with adapters:
`Extractor`, `EventStore`, `Embedder`, `ProjectionBackend`. The cleanest
contributions add a new adapter without touching the core.

## Good first issues

- **`OllamaExtractor`** — a local-model fact extractor (mirror `AnthropicExtractor`).
- **OpenAI / LlamaIndex integrations** — like `clients/langchain`.
- **True BM25** — swap Postgres `ts_rank` for `pg_search`/ParadeDB in `store_postgres`.
- **Expose more on the MCP tools** — `session_id` on `add_memory`, a `timeline` tool.

## Pull requests

1. Branch off `main`.
2. Add/keep tests green (`pytest`) and the spike passing; CI must be green.
3. Keep the zero-dependency guarantee intact.
4. Clear commit messages; small, focused PRs. Note what users will notice in
   [CHANGELOG.md](CHANGELOG.md).

## Code style

Python 3.11+, type hints, `ruff check` and `mypy` clean (`line-length = 100`). Match the
surrounding code's comment density and naming.

By contributing you agree your work is licensed under **Apache-2.0**.
