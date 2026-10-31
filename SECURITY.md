# Security Policy

## Reporting a vulnerability

Email **hello@hedgerow.dev** with a description of the issue, the affected version or commit, and
steps to reproduce. Please do not open a public GitHub issue for a security report.

You should get an acknowledgement within 5 business days. This project is maintained by one person,
so fix timelines vary with severity and complexity, but we'll keep you updated as we work on it.

If you'd like to encrypt your report, ask for a key in your first email.

## Scope

In scope:

- Vulnerabilities in Rowan itself: the scanner, its resolvers, the cross-file analysis engine, the
  MCP server, and the supporting scripts (`rowan2/`, `scripts/`). Examples: unsafe deserialization
  of a scan target's files, command injection via a crafted repository, path traversal in report or
  snippet reading, or a way for a scanned codebase to execute code during a scan.
- Vulnerabilities in how Rowan installs or verifies its Opengrep dependency
  (`rowan2/install_opengrep.py`).

Out of scope:

- False negatives or false positives in the rule specs (`rowan2/specs/`). These are quality issues,
  not security vulnerabilities. Please open a normal GitHub issue instead.
- Vulnerabilities in Opengrep itself: report those upstream at
  [opengrep/opengrep](https://github.com/opengrep/opengrep).
- Vulnerabilities in a project that Rowan's own rules or benchmarks reference. Report those to
  that project directly.

## Threat model

Rowan reads untrusted source code. It never executes the scanned project's code and never sends
source code to an LLM.

What Rowan does:

- Runs Opengrep, `basedpyright-langserver`, and the bundled TypeScript extractor with list-form
  arguments (`shell=False`), sanitized environments, and timeouts.
- Skips symlinks during source, model, and manifest discovery, and verifies that snippet reads stay
  inside the target directory.
- Restricts the MCP server (`rowan-mcp`) to operator-configured allowed root directories and only
  permits `python` interpreters explicitly listed by the operator.
- Makes no network calls during `rowan scan` unless `--sca` is passed, which sends only package
  names and versions to `api.osv.dev`.

What Rowan does not do:

- It is not a sandbox. While file sizes, recursion depths, and subprocess timeouts are bounded,
  there is no OS-level CPU or container isolation around the parsers.
- Passing `--python /path/to/interpreter` runs that interpreter (`--version` and via
  `basedpyright-langserver`) to inspect installed packages: only pass an interpreter you trust.

If you scan code you do not trust on a shared host, run Rowan inside a container or VM with no
network and no secrets in its environment.

## Disclosure

We ask for a reasonable window to investigate and ship a fix before any public disclosure. We'll credit
reporters who want credit once a fix is out, unless you'd rather stay anonymous.
