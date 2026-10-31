# Contributing

## Setup

```bash
git clone https://github.com/hedgerow-dev/rowan-v2.git
cd rowan-v2
uv sync --extra dev --extra mcp
```

Install the Opengrep taint engine (verified against a built-in SHA-256 for the pinned version):

```bash
uv run rowan install-engine
export PATH="$HOME/.local/bin:$PATH"
uv run rowan self-test
```

Bumping the pinned engine means updating `PINNED_VERSION` and all platform SHA-256 hashes in `rowan2/install_opengrep.py` together after verifying each binary's Sigstore signature.

## Running tests and lint

```bash
# Inner loop: run only tests affected by files changed vs main
uv run python scripts/fasttest.py

# Full test suite (merge gate)
uv run pytest

# Linter and formatter check
uv run ruff check .
uv run ruff format --check .
```

Enable the pre-push hook so `ruff check .` runs automatically before `git push`:

```bash
git config core.hooksPath .githooks
```

## Project structure

See [ARCHITECTURE.md](ARCHITECTURE.md) for the scan pipeline and module map.

## Adding or updating specs (`rowan2/specs/`)

Rowan v2 rules are generated from declarative YAML specs under `rowan2/specs/`:
- `sources.yaml` — untrusted input sources by language and `SourceKind` (`http_input`, `cli_input`, `file_input`, `db_input`, `llm_output`, `mcp_tool_input`).
- `sanitizers.yaml` — global and class-specific sanitizers.
- `stores.yaml` — second-order storage write and read patterns.
- `classes/*.yaml` — vulnerability class specs (`<lang>-<class>.yaml`) defining sinks, class-local sanitizers, CWE, and severity.

### Validating a spec change (required)

1. **Test both positive and negative cases.** Add a vulnerable flow and a safe/sanitized counterpart in `tests/v2/fixtures/rules/` (or `tests/v2/fixtures/crossfile*` for cross-file behavior) and assert on both in `tests/v2/`.
2. **Never author or tune against `benchmark/ground_truth/`.** The benchmark corpora are a regression check, not a target. Every change must have a real-code or framework-specification reason and its own unit fixture.
3. **Benchmarks measure, they do not steer:**
   - Decide on the merits, then measure.
   - When a benchmark surfaces a problem, fix the underlying code-level problem, not the score.
   - Never key patterns, allowlists, or suppressions to benchmark repo names, paths, function names, or seeded quirks.
   - Never change a scorer, parser, matcher, or ground truth to move Rowan's number unless correcting a real misreading of Rowan's output, reported separately.

## Code style and review policy

- Python 3.10+ with type annotations on public functions.
- Line length: 100 characters (`ruff check .` and `ruff format --check .`).
- Security lints enabled (`S` selector in `[tool.ruff.lint]`).
- **Independent review after each batch (#27):** Every batch of changes gets an independent read-only review before closing out the work.
- If `rowan2/schema.py` changes, regenerate the published JSON Schema with `uv run python -m rowan2.export_schema` and run `uv run pytest tests/v2/test_schema.py`.
