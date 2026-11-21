# Architecture

Rowan (`rowan2`) is a deterministic static application security testing (SAST) scanner built around Opengrep's compiled taint engine and language-specific call-graph resolvers (`basedpyright` for Python, the TypeScript compiler for TypeScript/JavaScript, and `tree-sitter-go` for Go). It also scans model artifacts via Hayward and checks dependency advisories via OSV.dev with call and taint reachability.

## Scan pipeline (`rowan2.scan.scan`)

```
                      ┌──────────────────────────┐
                      │  rowan CLI / rowan-mcp   │
                      │  (cli.py / mcp_server.py)│
                      └────────────┬─────────────┘
                                   │
                      ┌────────────▼─────────────┐
                      │       scan.scan()        │
                      │    + rules.load_rules()  │
                      └────────────┬─────────────┘
                                   │
       ┌───────────────────────────┼───────────────────────────┐
       │                           │                           │
┌──────▼───────┐           ┌───────▼───────┐           ┌───────▼───────┐
│ resolve_py   │           │  resolve_ts   │           │  resolve_go   │
│ (basedpyright│           │ (TypeScript   │           │ (tree-sitter  │
│  LSP demand) │           │   compiler)   │           │   Go AST)     │
└──────┬───────┘           └───────┬───────┘           └───────┬───────┘
       └───────────────────────────┼───────────────────────────┘
                                   │
                      ┌────────────▼─────────────┐
                      │   crossfile.opaque_calls │
                      │  -> opengrep.scan()      │
                      │     (in-file taint)      │
                      └────────────┬─────────────┘
                                   │
                      ┌────────────▼─────────────┐
                      │    crossfile.analyze()   │
                      │  (multi-hop call, field, │
                      │   & store taint walks)   │
                      └────────────┬─────────────┘
                                   │
                      ┌────────────▼─────────────┐
                      │  guards.filter_guarded() │
                      │  (dominating AST guards) │
                      └────────────┬─────────────┘
                                   │
                      ┌────────────▼─────────────┐
                      │      agents.link()       │
                      │ (prompt flows + tools)   │
                      └────────────┬─────────────┘
                                   │
       ┌───────────────────────────┼───────────────────────────┐
       │                           │                           │
┌──────▼───────┐           ┌───────▼───────┐           ┌───────▼───────┐
│   deps.py    │           │   models.py   │           │   authz.py    │
│ (--sca OSV + │           │ (Hayward model│           │ (--authz Gin, │
│  reachability│           │  file check)  │           │ FastAPI,Flask)│
└──────┬───────┘           └───────┬───────┘           └───────┬───────┘
       └───────────────────────────┼───────────────────────────┘
                                   │
                      ┌────────────▼─────────────┐
                      │   schema.ScanResult      │
                      │  (Text / JSON / SARIF)   │
                      └──────────────────────────┘
```

## Module map (`rowan2/`)

| Module | Purpose |
|---|---|
| `cli.py` | Click CLI (`rowan scan`, `rowan check-model`, `rowan install-engine`, `rowan self-test`). |
| `mcp_server.py` | MCP server (`rowan-mcp`) exposing scan, finding details, coverage, and model inspection with operator-allowlisted Python interpreters and a 5-repo LRU cache. |
| `scan.py` | Top-level scan orchestrator combining resolvers, in-file Opengrep, cross-file analysis, guard filtering, agent linking, model scanning, SCA, and route authz checks. |
| `rules.py` | Compiles `rowan2/specs/sources.yaml`, `sanitizers.yaml`, `stores.yaml`, and `classes/*.yaml` into `RuleSet` specs and Opengrep rule YAML. |
| `opengrep.py` | Runs Opengrep subprocesses with list-form arguments, sanitized environment, process-group timeouts, `--jobs` core bounds, and bare-`\r` normalization. |
| `crossfile.py` | Demand-driven cross-file taint propagation across functions, methods, callbacks, threadpool wrappers, object fields, and persistent stores (`stores.py`), backed by a content-addressed answer cache. |
| `resolve_py.py` | Python call resolver driving `basedpyright-langserver` over stdio, including `typing.Protocol` implementation resolution. |
| `resolve_ts.py` | TypeScript and JavaScript call resolver running `rowan2/ts/extract.js` on the bundled TypeScript compiler (`rowan2/ts/vendor/typescript.js`). |
| `resolve_go.py` | Go call and interface resolver built on `tree-sitter-go`. |
| `guards.py` | AST dominating-guard post-filter across Python, TypeScript/JavaScript, and Go (equality/membership allowlists, path containment checks, URL host checks, type checks, and helper guards). |
| `stores.py` | Second-order taint matching between store writes and store reads (`rowan2/specs/stores.yaml`). |
| `agents.py` | Joins untrusted prompt flows (`py-agent-trust-boundary`) with privileged tool capabilities reachable from the agent call site. |
| `authz.py` | Route check, on by default (`--no-authz` turns it off), (`CWE-862`) for Go Gin, Python FastAPI, and Python Flask admin/internal routes reachable behind login-only dependencies. |
| `deps.py` | Connects dependency advisories (`sca.py`) and vulnerable symbol metadata (`vulndata.py`) to call-graph and taint reachability; computes `unmodelled_packages` in Python coverage. |
| `sca.py` | Lockfile and manifest parsers (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `Cargo.lock`) and OSV.dev client. |
| `versions.py` / `cvss4.py` | Ecosystem version range evaluators (PEP 440, SemVer, Go, Cargo, Maven) and CVSS v4.0 vector scoring. |
| `models.py` | Scans ML model files (pickle, PyTorch, GGUF, safetensors, ONNX, Keras, TensorFlow) without loading them, via `hayward`. |
| `diff.py` | Computes changed lines since a git ref (`--diff BASE`) and filters findings whose flow touches a changed line. |
| `schema.py` / `export_schema.py` | Frozen Pydantic `ScanResult` schema (`docs/schema/v2-finding.schema.json`), canonical JSON, and SARIF 2.1.0 output formatters. |
| `install_opengrep.py` | Downloads and verifies the pinned Opengrep binary against a built-in SHA-256 (or Sigstore cosign for non-default versions). |

## Evidence tiers and coverage honesty

Every finding carries an `EvidenceTier` (`FLOW_VERIFIED`, `ARTIFACT_VERIFIED`, or `PATTERN_ONLY`) and explicit `Assumption` entries (`OPAQUE_CALL`, `DYNAMIC_DISPATCH`, `UNVERIFIED_GUARD`, `ASSUMED_ TAINT`, etc.). Every `ScanResult` reports per-language `LanguageCoverage` (`files_parsed`, `files_failed`, `bounds_hit`, `calls_unresolved`, `failed_files`, and `unmodelled_packages`).
