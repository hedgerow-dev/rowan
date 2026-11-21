# Using Rowan (for AI coding agents)

Rowan is a security scanner. It reads source files and reports places where
untrusted input (web requests, agent tool arguments, AI model output, stored data)
reaches a dangerous call. It never runs the scanned code.

## Setup (once)

```bash
pipx install ".[mcp]"     # from a checkout of this repo (or: uv tool install ".[mcp]")
rowan install-engine      # downloads Opengrep, checked against a built-in hash
rowan self-test           # expect three [OK] lines; exit 1 means setup is broken
```

## Scan

```bash
rowan scan /abs/path/to/repo -f json -o rowan.json
rowan scan . -f json | jq -r '.findings[] | "\(.severity) \(.evidence_tier) \(.rule) \(.flow[-1].file):\(.flow[-1].line)"'
```

`-f json` without `-o` writes to stdout. Exit codes: 0 the scan finished, 1 a
`--fail-on` threshold matched, 2 error or no file analyzed (read stderr: the scan is
incomplete).

## Read a finding (JSON)

- `rule`: bug class, then where the input came from, e.g. `py-command-injection.http_input`
- `severity`: `low`, `medium`, `high` or `critical`
- `evidence_tier`: `taint-flow` (the path was computed), `artifact-verified`,
  `pattern-only` (nothing proven, medium at most), or `exploit-confirmed` (proven live
  by a validator such as ai-red; never set by a scan, see `validation`)
- `message`: what is wrong and how to fix it
- `flow`: steps from source to sink, each with `file`, `line`, `snippet`. The last
  step is the dangerous call.
- `entries` (web findings in Flask, FastAPI or Django routes, and MCP tools): how an attacker reaches
  the source, one per place the route is mounted: `methods`, the full `path` with
  prefixes, and the request `field` and its `location` (form, query, json, path,
  header, cookie) when the flow shows which. For a tool argument inside an MCP tool,
  `kind` is `mcp` with the served `tool` name and the argument `field`. Absent when not
  known.
- `assumptions`: guesses the analysis made. Each one lowers severity by one level.
- `coverage` (top level): files and calls not analyzed. No finding there is not
  evidence of safety.

## Check a fix

Edit the code, then run the same scan again and confirm the finding's `id` is gone.
Ids do not contain line numbers, so they survive unrelated edits.

## Useful flags

```text
--fail-on high              exit 1 on a high or critical finding (CI gate)
--diff origin/main          only findings on lines changed since that git ref (needs a git checkout)
--exclude tests             skip paths (repeatable glob)
--python .venv/bin/python   follow calls into installed packages. Rowan RUNS this interpreter.
--sca                       check dependencies for known CVEs. Sends package names and versions to osv.dev.
--no-authz                  skip the web route permission check (on by default; pattern-only, medium at most)
--more-checks               also run setting checks still being measured: literal keys, == on secrets, tokens in URLs, CSRF off, whole user records in responses
-f sarif                    SARIF for GitHub code scanning
```

## MCP server

`rowan-mcp` (needs the `mcp` extra; `rowan-mcp --help` describes it). Set
`ROWAN_MCP_ROOTS` to the folders it may scan. Tools: `scan(path)`,
`check_flow(file, line)`, `recheck(file, line)`, `explain(finding_id)`, `coverage()`.
`scan` returns counts only, never a finding list: ask `check_flow` about the lines
you suspect.

## Do not

- Do not pass `--sca` or `--python` without the user's consent (network use, code execution).
- Do not treat "No problems found" as proof the code is safe. Check `coverage`.
- Do not report a `pattern-only` finding as a confirmed bug. Read its `flow` first.
- Do not paste reports anywhere public without review. They contain source snippets.
