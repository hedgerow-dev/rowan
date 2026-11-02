# Get started with Rowan v2

Rowan v2 gives deterministic evidence for AI and agent code: the same input gives the same output.
Every High or Critical finding carries a computed flow from untrusted input to the dangerous call.
Every scan says what it could not see.

> **Preview** (`rowan-sast 2.0.0`). v2 replaces v1: the command is still `rowan`.
> A finding is evidence to check, and a quiet scan is not proof that a project is safe.

## 1. Install

You need Python 3.10 or newer. v2 is not on PyPI yet; install it from the v2
checkout we shared with you (branch `main`). From inside that checkout:

```bash
pipx install ".[mcp]"
```

With uv instead: `uv tool install ".[mcp]"`. The `mcp` extra is for the agent
server (section 6). Then install the Opengrep engine and check the setup:

```bash
rowan install-engine
rowan self-test
```

`self-test` should print `[OK]` three times. `install-engine` checks the
Opengrep download against a hash built into Rowan. The Python call resolver
(basedpyright) installs automatically and brings its own Node, and the
TypeScript compiler ships inside the package. No other runtime is needed.

## 2. Your first scan

```bash
rowan scan /absolute/path/to/your-project
```

The scan reads your files. It does not run your project's code, unless you pass `--python`.

| Option | What it does |
|---|---|
| `-f text` | Readable summary (the default). |
| `-f json` | Full findings with flow steps. Schema: [`docs/schema/v2-finding.schema.json`](../schema/v2-finding.schema.json). |
| `-f sarif` | SARIF 2.1.0 for code scanning tools. Flows become code flows; any other finding's evidence (such as why a dependency is or is not reachable) is in its message. A dependency CVE's reachability is also in `properties.reachability` as one word: `traced`, `called`, `malicious`, `no_resolved_call`, `function_unknown` or `not_checked`. |
| `-o FILE` | Write the report to a file. |
| `--fail-on high` | Exit 1 if any finding is this severe or worse (`low`, `medium`, `high`, `critical`). For CI. |
| `--python FILE` | Your project's interpreter, so calls into its installed packages resolve. |
| `--no-cache` | Resolve every call again and ignore the cache. |
| `--sca` | Check dependency manifests and lockfiles for known CVEs on osv.dev. Off by default. |
| `--exclude GLOB` | Leave out paths matching GLOB: the repo-relative path or a directory on it (`tests`, `*_pb2.py`, `src/gen/*`). Repeatable. Excluded files are not scanned and not counted. |

Exit codes: 0 scan finished, 1 `--fail-on` matched, 2 error (bad arguments, or the engine failed).

**`--python` runs that interpreter** to learn where packages are installed.
A project's virtualenv can run project code when Python starts, so only pass
one you trust. Without `--python`, Rowan uses its own interpreter.

**The cache** holds resolved calls, not findings, outside the repo: `~/Library/Caches/rowan2`
on macOS, `~/.cache/rowan2` on Linux. `ROWAN2_CACHE_DIR` moves it.
A single file gets in-file analysis only; scan the directory for cross-file flows.

**`--sca` sends your package names and versions to osv.dev.** Without it, nothing
goes over the network and nothing is parsed: the manifests are listed under
`dependencies` in the coverage as not analyzed. With it, each CVE gets the best tier
its evidence earns:

| Tier | When | Severity |
|---|---|---|
| `taint-flow` | Attacker input (a request, a tool parameter, model output, a file or a stored value) reaches a call to the advisory's vulnerable function, in one file or across files. The finding shows the whole path. | The advisory's, one level lower: the advisory rarely says which argument is the dangerous one. |
| `artifact-verified` | Your Python code calls the vulnerable function (as the call resolver sees it), but no attacker input was found reaching it. The finding points at the call. | Medium at most: called is not exploitable. |
| `pattern-only` | The function is not called, is unknown, the package is not Python, or the version is not pinned. | Capped at Medium. |

A function named only in the advisory's prose, not its structured data, costs one
more level. A pin to a known-malicious version is `artifact-verified` and Critical.
Calls Rowan could not follow on these paths are counted in the `dependencies`
coverage. If osv.dev cannot be reached, or a manifest cannot be parsed, it is listed
as not analyzed; the scan still finishes.
`--sca` results depend on osv.dev data at scan time, so two runs on the same input can differ as advisories change.

### In a pull request

```bash
rowan scan . --diff origin/main --fail-on high
```

`--diff BASE` reports only findings whose flow (source, any step, or sink) is on a
line changed since BASE, or in a new file. Changed means commits since the branch
left BASE, staged and unstaged edits, and untracked files. A renamed file counts
only for the lines that changed in it, and a changed model file for every line.
Deleting lines counts too: a deletion inside a function marks that whole function,
so removing a sanitizer or a check still reports the flow it protected. The whole repo is still scanned, since flows
need context, so coverage stays repo-wide. The text output says so:

```text
CRITICAL py-command-injection.http_input  new.py:7  source=http_input  assumptions=0
...
coverage is for the whole repo; findings filtered to 1 changed files
1 findings
```

`--fail-on` applies to the filtered findings. If PATH is not in a git repo, or BASE
is unknown, the scan exits 2 (`rowan: error: unknown git ref 'nope'`). In CI, fetch
BASE first (for example `git fetch origin main`, with enough history to find where
the branch started). `--diff` asks `git` only about commits, the index and stored
files, and reads the working tree itself, so programs named in the repo's own
`.git/config` (filters, textconv, an fsmonitor hook) never run. In a partial
clone, a base-version file that is not downloaded is an error, not a fetch.

## 3. Reading a finding

From the checkout, run `rowan scan tests/v2/fixtures/rules/command -f text`.
Trimmed output:

```text
CRITICAL py-command-injection.http_input  cross_file/aliased_from_import/c.py:4  source=http_input  assumptions=0
CRITICAL py-command-injection.llm_output  llm_openai_os_system.py:14  source=llm_output  assumptions=0
CRITICAL py-command-injection.tool_param  tool_langchain_decorator.py:9  source=tool_param  assumptions=0

Coverage:
  python: 71 parsed, 0 failed or skipped, 1 hit a resource bound
28 findings
```

Each line gives the severity, the rule (bug class plus source kind), the dangerous
call (the sink), where the input came from, and how many assumptions were made.
Source kinds: `http_input`, `tool_param` (agent tool arguments), `llm_output`,
`file`, `config` and `store` (data read back from a database, vector store or queue).

**Evidence tiers.** Every finding has one:

| Tier | Meaning |
|---|---|
| `taint-flow` | Rowan computed the path from the source to the sink, step by step, including into a dependency's vulnerable function (`--sca`). |
| `artifact-verified` | A model file's own structure shows the danger (section 5), or your code calls a dependency's vulnerable function (`--sca`). |
| `pattern-only` | The shape matched, but nothing was proven. Capped at Medium. |

**Severity is computed, not set.** Each bug class has a base severity. Each
assumption lowers it by one level. Pattern-only evidence is capped at Medium.
So a High or Critical always rests on computed evidence.

**Assumptions** are things the analysis took on trust. From
`rowan scan tests/v2/fixtures/crossfile_ts/name_match -f json`, trimmed:

```json
"assumptions": [
  { "detail": "call to impl.runIt resolved by import name, not by type", "file": "app.ts", "kind": "name-match-call", "line": 9 }
],
"base_severity": "critical",
"evidence_tier": "taint-flow",
"flow": [
  { "file": "app.ts", "kind": "source", "line": 9, "snippet": "req.query" },
  { "file": "app.ts", "kind": "propagate", "line": 9, "note": "argument to impl.runIt", "snippet": "req.query.cmd" },
  { "file": "impl.ts", "kind": "propagate", "line": 4, "snippet": "cmd" },
  { "file": "impl.ts", "kind": "sink", "line": 4, "snippet": "cmd" }
],
"severity": "high",
```

The compiler could not prove which function `impl.runIt` is, so Rowan matched
it by name. That guess lowers the finding from Critical to High. The other
kind is `store-key-match`: a read from a store was paired with an earlier
write by its key.

**The flow** lists each step (`source`, `propagate`, `sanitizer`, `sink`) with file, line
and snippet; read it top to bottom to check the finding. The `id` leaves out line numbers,
so it stays the same when code moves.

## 4. Coverage: what was not analyzed

Every scan ends with a coverage block. A folder with one Flask app and one
minified bundle gives:

```text
Coverage:
  javascript: 0 parsed, 1 failed or skipped, 0 hit a resource bound
    not analyzed: bundle.min.js
  python: 2 parsed, 0 failed or skipped, 0 hit a resource bound
```

- **failed or skipped:** not analyzed, listed by path. Minified bundles are skipped on purpose.
- **hit a resource bound:** a file hit a time, memory or size limit, or a
  cross-file trace stopped at its depth limit.
- **calls_unresolved** (JSON and SARIF): calls the resolver could not follow.
  Flows through them are not seen.
- **Not analyzed:** file types and folders never read. `.gitignore` is not
  used, so test and example folders are scanned.
- **unmodelled packages** (`unmodelled_packages` in JSON and SARIF, Python only, folder
  scans only): third-party packages the code imports that no source, sink or sanitizer
  names, with how many files import each, such as `unmodelled packages: sanic (2 files)`.
  Input arriving through one of them is not seen. The standard library, the repo's own
  modules and a few pure-data packages are left out. Names are import names (`jwt`,
  not `PyJWT`), and a package counts as modelled if any spec names it at all.

"No findings" only means something for code that was read, so every scan says which code that was.

## 5. Model files: `rowan check-model`

```bash
rowan check-model model.pkl
```

```text
CRITICAL model-pickle-denied-callable  model.pkl:1  source=none  assumptions=0

Coverage:
  models: 1 parsed, 0 failed or skipped, 0 hit a resource bound
1 findings
```

It checks one file (pickle, PyTorch, safetensors, GGUF, ONNX, Keras and more) without
loading it, using [Hayward](https://github.com/hedgerow-dev/hayward). Same `-f`, `-o`
and `--fail-on` options. `rowan scan` also checks model files it finds.

## 6. Using it from an agent (MCP)

`rowan-mcp` is an MCP server with four tools:

- `scan(path, python)`: scans a repo and returns counts and coverage gaps. **It never lists findings.**
- `check_flow(file, line)`: does untrusted input reach a sink in this statement? A yes comes with the flow.
- `explain(finding_id)`: one finding's full evidence.
- `coverage()`: what the scan could not see.

There is no lead list on purpose: in our testing, an agent handed the full
list anchored on it and missed other bugs. The agent forms its own hypotheses
("this tool argument reaches a shell") and asks `check_flow`. If the answer
says the file was not fully analyzed, "no flow found" is not evidence of safety.

Example config, with absolute paths (`which rowan-mcp` prints the server's):

```json
{
  "mcpServers": {
    "rowan": {
      "command": "/absolute/path/to/rowan-mcp",
      "env": {
        "ROWAN_MCP_ROOTS": "/absolute/path/to/your-project"
      }
    }
  }
}
```

`ROWAN_MCP_ROOTS` lists the folders the server may scan, separated by `:`
(`;` on Windows); without it, only the server's working directory. Paths
outside are refused, so a prompt-injected agent cannot read other repos
through the server. It is a path check, not a sandbox. The `python` option of `scan` runs that interpreter, so
the server accepts only interpreters listed in `ROWAN_MCP_PYTHONS` (same separator, empty by
default), and refuses one inside the scanned repo or an allowed root.

## 7. What v2 covers today

**Languages:** Python (cross-file via basedpyright), TypeScript and JavaScript (one rule set, cross-file via the TypeScript compiler).

| Bug class | Python | TypeScript / JavaScript |
|---|---|---|
| Command injection | yes | yes |
| Code execution (`eval`, `exec` and similar) | yes | yes |
| SQL injection | yes | yes |
| Path traversal | yes | yes |
| SSRF | yes | yes |
| Unsafe deserialization | yes | no |

**Sources it knows:** HTTP input (Flask, FastAPI, Starlette, Django, Express,
Next.js route handlers, Koa), agent tool arguments (LangChain, MCP servers,
Pydantic AI, Vercel AI SDK), LLM output (OpenAI, Anthropic, LangChain, OpenAI
Agents SDK, Pydantic AI, Google ADK, Claude Agent SDK, AI SDK `generateText`),
Hugging Face Hub downloads, and data read back from stores (SQLAlchemy and
Django models, LangChain vector stores, LangGraph state, Celery tasks).

**Not covered yet:**

- Go, Java, Kotlin, C#, Ruby, PHP and Rust: not scanned at all, so no Go or Java cross-file analysis.
- Template injection and XSS, XXE, open redirect, NoSQL injection, hardcoded secrets.
- Unsafe deserialization in TypeScript and JavaScript.
- v1 features: baselines, HTML reports, `hunt`, and the
  authorization (BOLA/IDOR) pass. They stay in v1 (`rowan-sast` 0.4.x).

## 8. Troubleshooting

| Symptom | What to do |
|---|---|
| `rowan: command not found` | Add the folder `pipx environment --value PIPX_BIN_DIR` (or `uv tool dir --bin`) prints to your `PATH`. |
| `self-test`: `opengrep found` fails | Run `rowan install-engine`, then `rowan self-test` again. |
| No Python cross-file flows | Check that `engine_version` in the JSON names `basedpyright`. If not, set `ROWAN2_PYRIGHT` to the path of `basedpyright-langserver`. |
| Many calls unresolved | Pass `--python` with your project's interpreter. |
| MCP refuses a path | Use an absolute path inside `ROWAN_MCP_ROOTS`; restart the server after changing its config. |
| Exit code 2 | Read stderr: bad arguments, or the engine failed. The scan is not complete. |

Report problems and surprises to us directly; that is what the preview is for.
