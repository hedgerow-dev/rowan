# Rowan

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Find security issues in AI and agent code, with evidence you can review.**

Rowan follows untrusted input (web requests, LLM output, agent tool arguments,
stored data) through your code to the place it does harm, across files and
functions, and shows you the path. It also checks model files and, when you ask,
your dependencies. It never runs your code.

Every finding says how strong its evidence is (a traced flow, a verified
artifact, or a pattern match) and lists the assumptions it rests on. Every
report lists what it could not analyze.

> **Alpha.** Treat every finding as a lead to check, not a confirmed bug.
> A clean report does not prove a project is secure.

## Quick start

You need **Python 3.10+** and [pipx](https://pipx.pypa.io) (on macOS:
`brew install pipx`, then `pipx ensurepath` and open a new terminal).

**1. Install Rowan:**

```bash
pipx install rowan-sast
```

Already use uv? `uv tool install rowan-sast` works too.

**2. Install the scan engine** ([Opengrep](https://github.com/opengrep/opengrep)) and check it:

```bash
rowan install-engine
export PATH="$HOME/.local/bin:$PATH"
rowan self-test
```

`self-test` should print `[OK]` three times. The default engine version is
checked against a SHA-256 built into Rowan.

**3. Scan a project:**

```bash
rowan scan /path/to/your-project
```

More detail, the MCP server and troubleshooting: [getting started](docs/v2/getting-started.md).

## Common commands

```bash
rowan scan PATH                          # readable report
rowan scan PATH -f json -o report.json   # save a report (also: sarif)
rowan scan PATH --fail-on high           # CI: exit 1 on a high or critical finding
rowan scan PATH --diff origin/main       # only findings touching changed lines
rowan scan PATH --sca                    # also check dependencies for known CVEs
rowan scan PATH --exclude tests          # leave paths out (repeatable glob)
rowan scan PATH --python .venv/bin/python  # resolve calls into installed packages
rowan check-model model.pt               # one model file, without loading it
```

Reports can contain source code: review them before sharing.

## What it checks

| Area | Coverage |
|---|---|
| Python | Command, SQL and NoSQL injection, path traversal, SSRF, code execution, unsafe deserialization, template injection, XSS, XXE, open redirect, and the agent trust boundary (untrusted text reaching a model that can call privileged tools) |
| TypeScript and JavaScript | The same injection classes, plus prototype pollution |
| Go | Command and SQL injection, path traversal, SSRF; with `--authz`, admin routes any logged-in user can call |
| Java and Kotlin | Injection, path traversal, SSRF, deserialization, template and code execution, within one file |
| Model files | Pickle, PyTorch, GGUF, safetensors, Keras, ONNX, TensorFlow and more, via [Hayward](https://github.com/hedgerow-dev/hayward) |
| Dependencies | With `--sca`: known CVEs from osv.dev, whether your code calls the vulnerable function, and whether untrusted input reaches it |

Flows are followed across files and functions in Python, TypeScript, JavaScript
and Go. Java and Kotlin get within-file analysis only.

## Privacy

`rowan scan` never calls an LLM and never uploads your code. Its only network
call is the dependency lookup, which is off unless you pass `--sca`; it then
sends package names and versions to osv.dev. `rowan install-engine` downloads
Opengrep from GitHub.

## More

- [Getting started](docs/v2/getting-started.md): install, first scan, MCP setup, troubleshooting
- [Security policy](SECURITY.md): report a vulnerability in Rowan privately

## License

[MIT](LICENSE). Opengrep is a separate LGPL-2.1 engine, installed on its own
and run as a separate program; it is not bundled.
