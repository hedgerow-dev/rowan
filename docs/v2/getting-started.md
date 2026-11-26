# Get started with Rowan

Rowan finds places where outside input (a web request, an AI model's reply, an
agent tool's arguments, stored data) reaches something dangerous, such as a shell
command or a database query. It shows the path the input takes. The same code
always gives the same report, and every report says what Rowan could not read.

> **Preview** (`rowan-sast 2.0.0`). The command is `rowan`. Treat each problem as a
> lead to check, and a clean report as "nothing found", not "safe".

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
| `-f sarif` | SARIF 2.1.0 for GitHub code scanning and similar tools. A dependency CVE's reachability is in `properties.reachability` (`traced`, `called`, `malicious`, `no_resolved_call`, `dependency_may_call`, `function_unknown` or `not_checked`). |
| `-o FILE` | Write the report to a file. |
| `--fail-on high` | Exit 1 if any finding is this severe or worse (`low`, `medium`, `high`, `critical`). For CI. |
| `--python FILE` | Your project's interpreter, so calls into its installed packages resolve. |
| `--no-cache` | Resolve every call again and ignore the cache. |
| `--sca` | Check dependency manifests and lockfiles for known CVEs on osv.dev. Off by default. |
| `--exclude GLOB` | Leave out paths matching GLOB: the repo-relative path or a directory on it (`tests`, `*_pb2.py`, `src/gen/*`). Repeatable. Excluded files are not scanned and not counted. |
| `--diff BASE` | Only report problems on lines changed since git ref BASE ([below](#in-a-pull-request)). |
| `--no-authz` | Skip the web route permission check, which is on by default ([section 7](#7-what-rowan-covers-today)). Its findings are pattern matches, medium at most. |
| `--more-checks` | Also run the setting checks still being measured on real code: literal signing keys, secrets compared with `==`, tokens in URLs, CSRF protection turned off and user records sent whole. Medium at most. |
| `--jobs N` | CPU cores to use (default 6, about 1 GB each on a large repo). Lower it on small machines. |
| `--timeout SECONDS` | Time limit for each analysis pass (default 600). Raise it for a large repo on a slow machine. |

Exit codes: 0 scan finished, 1 `--fail-on` matched, 2 error (bad arguments, the engine failed, or no file could be analyzed; the report
is still written).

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
CRITICAL  new.py:7  py-command-injection.http_input, from web request input
  Untrusted input reaches a shell command. ...

Coverage:
...
coverage is for the whole repo; findings filtered to 1 changed files

1 problem found (1 critical). Each is a lead to check.
```

`--fail-on` applies to the filtered findings. If PATH is not in a git repo, or BASE
is unknown, the scan exits 2 (`rowan: error: unknown git ref 'nope'`). In CI, fetch
BASE first (for example `git fetch origin main`, with enough history to find where
the branch started). `--diff` asks `git` only about commits, the index and stored
files, and reads the working tree itself, so programs named in the repo's own
`.git/config` (filters, textconv, an fsmonitor hook) never run. In a partial
clone, a base-version file that is not downloaded is an error, not a fetch.

## 3. Reading a finding

A scan of a folder of command-injection examples, trimmed:

```text
CRITICAL  cross_file/aliased_from_import/c.py:4  py-command-injection.http_input, from web request input
  Untrusted input reaches a shell command. Pass arguments as a list without
  shell=True, or quote each value with shlex.quote.

CRITICAL  llm_openai_os_system.py:14  py-command-injection.llm_output, from AI model output
  Untrusted input reaches a shell command. Pass arguments as a list without
  shell=True, or quote each value with shlex.quote.

Coverage:
  python: 71 parsed, 0 failed or skipped, 1 hit a resource bound, 0 calls not followed across files

82 problems found (81 critical, 1 high). Each is a lead to check.
```

Each problem gives how serious it is, where the dangerous call is (file and line),
the rule (bug class, then where the input came from), and what to do about it. When
Rowan had to guess something on the way, it says how many guesses; the JSON report
lists them. Where input comes from (`source` in JSON): `http_input` (web requests),
`tool_param` (agent tool arguments), `llm_output` (AI model replies), `file`,
`config`, `store` (data read back from a database, vector store or queue) and
`weak_random` (a predictable generator such as `random`, for secrets made with it).

**Evidence tiers.** Every finding has one:

| Tier | Meaning |
|---|---|
| `taint-flow` | Rowan computed the path from the source to the sink, step by step, including into a dependency's vulnerable function (`--sca`). |
| `artifact-verified` | A model file's own structure shows the danger (section 5), or your code calls a dependency's vulnerable function (`--sca`). |
| `pattern-only` | The shape matched, but nothing was proven. Capped at Medium. |
| `exploit-confirmed` | A taint-flow finding a validator then proved live against a running copy of the app (ai-red's `validate --annotate`). Never set by a scan; the finding carries the `validation` records that show it. |

**Severity is computed, not set.** Each bug class has a base severity. Each
assumption lowers it by one level. Pattern-only evidence is capped at Medium.
So a High or Critical always rests on computed evidence. An exploit-confirmed
finding keeps its full base severity: the live run showed the path exists.
A flow whose every file is test, example, script or docs code is capped at Low,
whatever its evidence: a folder on its path is `tests`, `test`, `testing`,
`__tests__`, `e2e`, `examples`, `samples`, `demos`, `docs`, `scripts` or `benchmarks`
(singular, or with a suffix such as `sample-app`), or the file is named as a test
(`test_x.py`, `x_test.py`, `x_test.go`, `conftest.py`, `x.test.ts`, `x.spec.js`). That
code runs in development, CI or a reader's copy, not in what the project ships. The
text report says so under the finding. One shipped file on the flow keeps the full
rating.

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
kinds are `store-key-match`, a read from a store paired with an earlier write by
its key, and `source-chooser`, a flow from a source whose spec says who chooses its
value depends on how the program is run. A Hugging Face Hub download whose repo id
is not a literal is one: the id is often the operator's own flag, so a flow from it
is one level down. A repo id taken from a request or a tool call is also its own
finding from that source, at full severity.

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
- **cross-file runs timed out or failed** (`runs_timed_out` in JSON and SARIF, shown only when not
  0): Opengrep runs of the cross-file layer that hit the time limit or failed. Each drops a step
  of the trace, which can be a whole round, so findings through calls may be missing.
  The scan also warns on stderr. It still exits 0; a faster or less busy machine may
  finish the runs.
- **Not analyzed:** file types and folders never read. `.gitignore` is not
  used, so test and example folders are scanned.
- **unmodelled packages** (`unmodelled_packages` in JSON and SARIF, Python only, folder
  scans only): third-party packages the code imports that no source, sink or sanitizer
  names, with how many files import each, such as `unmodelled packages: sanic (2 files)`.
  Input arriving through one of them is not seen. The standard library, the repo's own
  modules and a few pure-data packages are left out. Names are import names (`jwt`,
  not `PyJWT`), and a package counts as modelled if any spec names it at all.

"No problems found" only means something for code that was read, so every scan says which code that was.

## 5. Model files: `rowan check-model`

```bash
rowan check-model model.pkl
```

```text
CRITICAL  model.pkl:1  model-pickle-denied-callable
  ...

Coverage:
  models: 1 parsed, 0 failed or skipped, 0 hit a resource bound, 0 calls not followed across files

1 problem found (1 critical). Each is a lead to check.
```

It checks one file (pickle, PyTorch, safetensors, GGUF, ONNX, Keras and more) without
loading it, using [Hayward](https://github.com/hedgerow-dev/hayward). Same `-f`, `-o`
and `--fail-on` options. `rowan scan` also checks model files it finds.

## 6. Using it from an agent (MCP)

`rowan-mcp` is an MCP server with five tools (`rowan-mcp --help` lists them):

- `scan(path, python)`: scans a repo and returns counts and coverage gaps. **It never lists findings.**
- `check_flow(file, line)`: does untrusted input reach a sink in this statement? A yes comes with the flow.
- `recheck(file, line)`: after an edit, scan that file again and answer for the line.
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

## 7. What Rowan covers today

**Languages:** Python, TypeScript and JavaScript, and Go, with flows followed across
files and functions. Java and Kotlin, within one file.

| Bug class | Python | TypeScript / JavaScript | Go | Java / Kotlin |
|---|---|---|---|---|
| Command injection | yes | yes | yes | yes |
| Code execution (`eval`, `exec` and similar) | yes | yes | no | yes |
| SQL injection | yes | yes | yes | yes |
| NoSQL injection | yes | yes | no | no |
| Path traversal | yes | yes | yes | yes |
| SSRF | yes | yes | yes | yes |
| Unsafe deserialization | yes | no | no | yes |
| Template injection | yes | yes | no | yes |
| XSS and XXE | yes | yes | no | no |
| Open redirect | yes | yes | no | no |
| Untrusted text reaching an AI agent that can call privileged tools | yes | yes | no | no |
| Prototype pollution | no | yes | no | no |

**Web routes (on by default, `--no-authz` turns it off):** routes that are missing a permission check. Admin or
internal routes any logged-in user can call (FastAPI, Flask, Go gin), and records
read or changed by an id from the request without checking who owns them (FastAPI,
Flask, Flask-RESTful and RESTX, Django and Django REST framework). Also a route with
no login at all in a FastAPI or Flask app whose routes mostly require one; routes meant
to be public (sign-in, health, docs) are left out. And an MCP server (FastMCP, or a
low-level server wired into a Starlette app by hand) served over
HTTP on a non-loopback host with no auth, or a custom write route on one whose handler
checks no auth (custom routes are never behind the server's auth). And an auth check that is skipped
while its key or secret is not set, where that secret ships empty, so the app is open
unless the operator sets it. These are pattern
matches, so medium at most. The design is in [idor.md](idor.md).

**Model files:** pickle, PyTorch, safetensors, GGUF, ONNX, Keras, TensorFlow and
more, with `rowan check-model` and during `rowan scan`.

**Dependencies, with `--sca`:** known vulnerabilities from osv.dev, and whether your
code calls the vulnerable function (section 2).

**Sources it knows:** web input (Flask, FastAPI, Starlette, Django, Express,
Next.js route handlers, Koa, Go net/http, gin, echo and fiber), agent tool arguments
(LangChain, MCP servers in Python, TypeScript and Go, Pydantic AI, Vercel AI SDK), AI model replies (OpenAI and compatible
servers through its SDK, Anthropic, LangChain, LiteLLM, Ollama, Google GenAI,
Bedrock, Cohere, OpenAI Agents SDK, Pydantic AI, Google ADK, Claude Agent SDK, AI SDK
`generateText`, and plain `requests`, `httpx`, `fetch` or `axios` calls to Ollama,
DeepSeek or another OpenAI-compatible server), Hugging Face Hub downloads, and data read back from stores
(SQLAlchemy and Django models, LangChain vector stores, LangGraph state, Celery
tasks).

**Not covered yet:**

- C#, Ruby, PHP and Rust: not scanned.
- Hardcoded secrets.
- AI model replies fetched with aiohttp or urllib, or from a URL kept only in another
  module's settings.
- v1 features: baselines, HTML reports and `hunt`. They stay in v1 (`rowan-sast` 0.4.x).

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
