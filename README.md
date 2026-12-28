# Rowan

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Find security problems in your code, with evidence you can check.**

Rowan finds places where outside input reaches something dangerous: a web request
that ends up in a shell command or a database query, or an AI model's reply that
ends up in `eval`. It follows the input across files and functions and shows the
path. It reads your files. It never runs your code and never uploads it.

> **Alpha.** Treat each problem Rowan reports as a lead to check, not a confirmed
> bug. "No problems found" means none were found in the files Rowan could read,
> not that the code is safe.

## Quick start

You need **Python 3.10 or newer** and [pipx](https://pipx.pypa.io) (on macOS:
`brew install pipx`, then `pipx ensurepath`, then open a new terminal).

**1. Install Rowan** (once):

```bash
pipx install rowan-sast
```

With uv: `uv tool install rowan-sast`. Add `[mcp]` (`pipx install "rowan-sast[mcp]"`) for the coding-agent MCP server.

**2. Install the scan engine** (once), then check that everything works:

```bash
rowan install-engine
rowan self-test
```

`self-test` should print `[OK]` three times.

**3. Scan a project:**

```bash
rowan scan /path/to/your-project
```

**4. Read the result.** Each problem says how serious it is, where it is, and
how to fix it:

```text
CRITICAL  app.py:11  py-command-injection.http_input, from web request input
  Untrusted input reaches a shell command. Pass arguments as a list without
  shell=True, or quote each value with shlex.quote.

1 problem found (1 critical). Each is a lead to check.
```

The `Coverage` lines above the verdict say what Rowan read and what it skipped.

More detail and troubleshooting: [getting started](docs/v2/getting-started.md).
Using Rowan from an AI coding agent: [AGENTS.md](AGENTS.md).

## Common commands

```bash
rowan scan PATH                          # readable report
rowan scan PATH -f json -o report.json   # save a report (also: sarif)
rowan scan PATH --fail-on high           # CI: exit 1 on a high or critical finding
rowan scan PATH --diff origin/main       # only findings touching changed lines
rowan scan PATH --sca                    # also check dependencies for known vulnerabilities
rowan scan PATH --no-authz               # skip the web route permission check (on by default)
rowan scan PATH --more-checks            # also run setting checks still being measured
rowan scan PATH --exclude tests          # leave paths out (repeatable glob)
rowan scan PATH --python .venv/bin/python  # follow calls into installed packages (Rowan runs it)
rowan check-model model.pt               # one model file, without loading it
```

Reports can contain source code: review them before sharing.

## What it checks

| Area | Coverage |
|---|---|
| Python | Command, SQL and NoSQL injection, path traversal, SSRF, code execution, unsafe deserialization, template injection, XSS, XXE, open redirect, and the agent trust boundary (untrusted text reaching a model that can call privileged tools) |
| TypeScript and JavaScript | The same injection classes, plus prototype pollution |
| Go | Command and SQL injection, path traversal, SSRF; admin routes any logged-in user can call |
| Web routes (pattern matches, medium at most; `--no-authz` turns off) | FastAPI, Flask, Django, Express, Hono and Fastify: admin routes any logged-in user can call, and routes with no login in an app whose other routes require one; Python also checks records read or changed by an id without checking who owns them; MCP (Python and TypeScript): servers on HTTP with no auth, custom write routes with no auth check, and missing Origin checks; any app: an auth check skipped while its secret is unset, where the secret ships empty |
| Secrets and logging | Whole-object secret logging in Python (Pydantic models and dataclasses) |
| Java and Kotlin | Injection, path traversal, SSRF, deserialization, template and code execution, within one file |
| Model files | Pickle, PyTorch, GGUF, safetensors, Keras, ONNX, TensorFlow and more, via [Hayward](https://github.com/hedgerow-dev/hayward) |
| Dependencies | With `--sca`: known CVEs from osv.dev, whether your code calls the vulnerable function, and whether untrusted input reaches it |

Flows are followed across files and functions in Python, TypeScript, JavaScript
and Go. Java and Kotlin get within-file analysis only.

## Privacy

`rowan scan` never calls an LLM and never uploads your code. Its only network
call is the dependency lookup, which is off unless you pass `--sca`; it then
sends package names and versions to osv.dev. `rowan install-engine` downloads
Opengrep from GitHub. Rowan never runs your code, with one exception you choose:
with `--python`, it starts that interpreter to find your installed packages, so
only pass one you trust.

## More

- [Getting started](docs/v2/getting-started.md): install, first scan, MCP setup, troubleshooting
- [AGENTS.md](AGENTS.md): instructions for AI coding agents
- [Security policy](SECURITY.md): report a vulnerability in Rowan privately

## License

[MIT](LICENSE). Opengrep is a separate LGPL-2.1 engine, installed on its own
and run as a separate program; it is not bundled.
