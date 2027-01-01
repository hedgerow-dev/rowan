# Changelog

## Unreleased

## v2.2.1 (2027-01-01)

- Added cross-file JavaScript/TypeScript MCP tool handler resolution for `server.tool(...)`, `server.registerTool(...)`, and `server.setRequestHandler(CallToolRequestSchema, ...)` when handlers are passed by identifier or object property.
- Extended `ts-mcp-http-no-origin-check` to match Node `server.on("request", ...)` / `addListener("request", ...)` listeners, and suppressed false positives for `createMcpExpressApp(...)` and sibling `app.use(...)` auth/origin middleware.
- Added `py-ssrf-follow-redirects` check for `httpx` calls with `follow_redirects=True` and guarded digit path segments in SSRF checks.

## v2.2.0 (2027-01-01)

- Added Java and Kotlin cross-file call resolution (`rowan2/resolve_jvm.py`) and JVM guard extraction (`rowan2/guards_jvm.py`), backed by `tree-sitter-java` and `tree-sitter-kotlin`.
- Added sinks for Playwright (`goto`), WebSockets (`connect`), `anyio` subprocesses, `psycopg` SQL composition, and Python file loaders (PIL, pypdf, python-docx, OmegaConf, soundfile, pyarrow).
- Added sanitizers across Python, TypeScript/JavaScript, Go, Java, and Kotlin (chained `pathlib` `.name`/`.stem`/`.suffix`, `.resolve()` containment checks, ORM/serializer lookups, scalar/UUID/hex/URL helpers).
- Hardened guards for Python fixed-key dict and schema unpacking, multi-parameter TypeScript/JavaScript/Go cross-file path helpers, traversal regexes, and derived literal `Set`s.
- Fixed `authz` non-attribute `call.func` handling, SCA empty/offline manifest classification, and Opengrep `.resolve()` containment sanitizer shadowing.

## v2.1.2 (2026-12-30)

- Bumped the pinned Opengrep engine from `v2.1.0` to `v2.2.0` (verified SHA-256 hashes and cosign signatures for all five release targets).

## v2.1.1 (2026-12-28)

- Published Rowan v2 on `hedgerow-dev/rowan` (`main`), preserving v1 on branch `v1`.
- Added `[project.urls]` (`Homepage`, `Source`, `Issues`) to `pyproject.toml`.
- Updated install instructions and repository URLs in `README.md`, `docs/v2/getting-started.md`, `AGENTS.md`, `CONTRIBUTING.md`, and `action.yml` for PyPI (`rowan-sast`).
- Preserved `.github/workflows/pinfold.yml` from `hedgerow-dev/rowan`.
- Removed internal-only audit, triage, and backlog notes from `docs/v2/`.

## v2.1.0 (2026-12-26)

- **Reconciled `feat/rowan-wave1-rules` (PR #152)**:
  Shared scan deadlines across post-passes (`guards`, `authz` including
  `scan_ts`, `secret_log`, `entries`), basedpyright cross-file wall-clock cap,
  non-Python Opengrep deadline share, spec-driven Python prefilters (including
  `py-mcp-token-verifier`), non-model archive member skipping in pickle checks,
  13 taint classes across Go/Java/Kotlin/Python/TS, 10 opt-in checks,
  Hono/Drizzle/TypeORM SQL expansions (deduplicated into `ts-hono-request`), and
  the precision gate (`scripts/check_precision_gate.py`).

- **Wave 19: JS/TS variable-array `CWE-88` guards, import-scoped `fsPromises.realpath`, and standalone validator near-misses**.
  Added `_ir_cwe88_var_array_guard()` in `rowan2/guards.py` backed by
  `decl`, `array_elems`, and single-use `arr_refs` extraction in
  `rowan2/ts/extract.js`: a local JS/TS variable argv array passed to a
  `CWE-88` CLI sink is suppressed and recorded in `guarded_sinks` only when it
  has a single local declaration, is referenced exclusively at the sink line
  (blocking aliasing, `shift`/`unshift`/`push`, `delete`, index writes, helper
  calls, and `Object.assign`/`Reflect` mutations without a mutator denylist),
  and either places a literal `"--"` after literal elements or passes every
  non-literal element before `"--"` through a `CWE-88` guard. Excluded
  numeric `type` checks for `CWE-88` because negative integers start with
  `"-"`. Scoped `fsPromises.realpath` collapse/absolute recognition in
  `rowan2/ts/extract.js` to unshadowed `(node:)?fs/promises` or
  `{ promises }` imports. Added `call_stmt` extraction and
  `unrecognized-validator` near-miss notes in `_ir_near_misses()` for
  standalone validator calls on the sink variable (or its root), using a
  separate `seen_call_lines` set so same-line `if` diagnostics remain visible.

- **Wave 18: Framework MCP Origin check (`CWE-346`), instance-aliased `child_process` (`CWE-78`/`CWE-88`), Pyodide embedded-interpreter sink (`CWE-94`), and JS/TS `req.user` authz FP fix**.
  Extended `ts-mcp-http-no-origin-check` from plain Node `createServer` to
  Express, Fastify, and Hono routes mounting `/mcp` or `/sse` (including
  subpaths and trailing slashes, 1- to 3-arg named handlers) with
  `@modelcontextprotocol/sdk` `StreamableHTTPServerTransport` or
  `SSEServerTransport`, without suppressing on static-key middleware names,
  bare `cors()`, `enableDnsRebindingProtection: false`, or `console.log`.
  Added class-field and constructor instance-alias bindings (`this.$FIELD = ...`
  and `$FIELD = ...`, including aliased imports and promisified `execFile`) to
  `ts-arg-injection` (`CWE-88`, both inline array and variable `args`) and
  `ts-command-injection` (`CWE-78`, covering `spawn-shell-true` with
  `const`/`let`/`var` options, string `shell` paths, callback trailing args,
  and `opts.shell = false`, plus `spawn-shell-interpreter` and
  `spawn-program-name`). Added `pyodide-run-python` (`CWE-94`) to
  `ts-code-execution`, binding the receiver to `loadPyodide(...)`, `.then()`,
  or dynamic `import("pyodide")` without flagging unrelated objects or
  type-only imports. Updated `rowan2/ts/extract.js` `nodeMentionsAuth` to
  recognize non-optional `req.user` / `request.user` / `ctx.user` / `c.user`
  reads and uncoalesced Hono `c.get("user")` (excluding assignment LHS,
  optional chaining, and Express header lookup `req.get("user")`).

- **Wave 17: Graduated Origin checks (`CWE-346`), MCP `TokenVerifier` source, OOP FastMCP authz, async/mutation multi-hop IDOR, and whole-object secret logging (`CWE-532`)**.
  Graduated `py-origin-prefix-check`, `ts-origin-prefix-check`, and
  `ts-mcp-http-no-origin-check` from `--more-checks` to default-on; hardened
  prefix/substring filters with `$ARG` metavariable regexes covering 2-arg
  calls and trivial scheme/delimiter literals; gated `ts-mcp-http-no-origin-check`
  on `http`/`https`/`node:http`/`node:https` imports and widened it to `/sse`,
  `const`/`let`/`var` handlers, and `function` declarations. Added
  `py-mcp-token-verifier` (`http_input`) in `sources.yaml` (and synced
  `_PY_SOURCE_HINTS`) for MCP SDK and FastMCP `TokenVerifier.verify_token`.
  Extended `authz.py` `py-mcp-http-without-auth` to class-scoped `self.<attr>`
  FastMCP servers (including cross-file subclasses and `self.<app> =
  self.<attr>.http_app()`), parameter-default hosts (respecting branch
  reassignment and required caller-chosen params), and `os.getenv(...) or
  "..."` defaults. Extended `py-object-without-owner-check` to unwrap `await`
  and `AnnAssign`, catch ORM mutation/modifier chains (`.delete()`, `.update()`,
  `.values()`, `.returning()`, `.limit()`, etc.) via receiver-chain inspection,
  handle unconditional 2-line `stmt = stmt.where(...)` refinement via
  `_always_in_branch`, propagate FastAPI body-model params into helpers, and
  resolve `self.<method>` and cached `self.<attr>.<method>` disambiguation.
  Added `rowan2/secret_log.py` (`py-secret-object-in-log`, `CWE-532`) with a
  two-phase byte prefilter, lazy line reading, transitive nested-model and
  inheritance tracking (separating `repr` vs `dump` visibility and rejecting
  third-party/qualified class collisions and `type`/`Callable` annotations),
  and support for `SecretStr`/`SecretBytes`,
  `Annotated[..., Field(repr=False)]`, `Literal[...]`, `repr=False`/`exclude=True`,
  and custom `__repr__`/`__str__`. Also gated `ts-mcp-http-no-origin-check` `/sse`
  on MCP imports, used `focus-metavariable` in `py-mcp-token-verifier`,
  excluded audit-column `.values(...)` payloads and propagated `scalar`/`execute`
  records in IDOR, and ordered `self.<attr>` FastMCP inheritance via BFS.

- **Wave 16: JS/TS authorization parity (`scan_ts`), `Hono`/`Fastify`/`node:http` sources, class-based TS MCP tools, `mssql`/`tedious` SQL sinks, and JWT fallback secret check**.
  Added `authz.scan_ts()` backed by `rowan2/ts/extract.js` `mode: "authz"` and
  `resolve_ts.authz_facts()` (sharing `_mode_facts()` and `parseFacts()` with
  guard extraction) for `ts-route-without-login` (`CWE-306`),
  `ts-privileged-route-login-only` (`CWE-862`),
  `ts-auth-skipped-when-secret-unset` (`CWE-306`), and
  `ts-mcp-http-without-auth` (`CWE-306`) across Express, Hono, Fastify, and
  `node:http`/`serve` MCP servers. Scoped function lookup per file, kept
  middleware ordering exact across mounted routers, tightened `TS_AUTH_WORD` and
  `AUTHZ_WORD` to identifiers only (excluding `session`, bare `access`, and
  `tokenCount`), required denying branches on privilege field checks, handled
  shadowed secret params/locals, chained env defaults, nested `try`/`if`
  blocks, Hono `await next()`/`c.text(..., 401)`, Fastify `reply.code(401)`,
  array `method` routes, and multi-router `app.use(...)`. Added
  `ts-hono-request`, `ts-node-http-request`, Fastify `route({ url, handler })`,
  and `inputSchema`-scoped class-based MCP tool sources in `sources.yaml`.
  Added `mssql`/`tedious` sinks (including callback form and `this.req.query`)
  to `ts-sql-injection.yaml` and default-on `ts-jwt-fallback-secret`
  (`CWE-798`) with strict import binding and split named/aliased import arms.

- **Wave 15: `guarded_sinks` verification surface and redirect-following SSRF checks (`CWE-918`)**.
  Added `GuardedSink` and optional `ScanResult.guarded_sinks` (omitted from
  JSON when empty, regenerated `docs/schema/v2-finding.schema.json`) to emit
  guard-suppressed taint flows with `guard_file`, `guard_line`, `guard_kind`,
  and attached `entries` without polluting SAST findings or recording FP
  filters (`_through_http_body`, `_shadowed_module`, `http-options`). Updated
  `_ir_guard()` to return `(kind, line)` and attached findings and guarded
  sinks in a single `entries.attach()` pass on directory scans (skipping it on
  single-file scans). Added `py-ssrf-guard-follows-redirects` and
  `ts-ssrf-guard-follows-redirects` (`CWE-918`, medium, pattern-only) for
  requests that follow redirects after an explicit SSRF/URL/IP validator call
  (including `if`/`assert` checks) or bound `ipaddress` check in the same
  function, honoring library defaults (`requests.head` and `httpx` default to
  no redirects; Node `http`/`https` and `undici.request` excluded) and
  disabling options (`allow_redirects=False`, `follow_redirects=False`,
  `redirect=False/0`, `retries=False/0`, `redirect: "manual"|"error"`,
  `maxRedirects: 0`, `followRedirect: false`).

- **Wave 14: JS/TS packaging discovery, tainted executables (`CWE-78`), and curated CLI argument injection (`CWE-88`)**.
  Added `opengrep.root_skip_dirs()` (shared by `discover()`, `sources()`,
  `deps.discover()`, and `models.discover_models()`) so top-level `build/` and
  `dist/` are scanned when no source tree exists outside them (unpacked npm
  tarballs, including packages with `package.json` entrypoints beside a `bin/`
  or root shim, ignoring `--exclude` and `exports.types`). Stripped standalone
  trailing inline `sourceMappingURL=data:` comment lines in `_minified()`
  without dropping surrounding code or adding blank lines, and warned in
  `rowan scan` when non-bound JS/TS failures exceed parsed files. Added
  tainted-executable sinks (`spawn`, `spawnSync`, `execFile`, `execFileSync`,
  promisified `execFile`, `subprocess.*` list/tuple/`executable=`,
  `asyncio.create_subprocess_exec`, `os.exec*`, `os.spawn*`) to
  `ts-command-injection` and `py-command-injection`. Added curated
  `ts-arg-injection` and `py-arg-injection` (`CWE-88`) classes for `git`,
  `kubectl`, `curl`, `ssh`, `scp`, `tar`, `rsync`, `find`, and `openssl` with
  non-dash-prefix sanitizers (excluding backslash escapes and signed numeric
  casts), leading-dash guards in `rowan2/guards.py` (requiring `ctx.direct` in
  Python and uncollapsed values in TS/JS), and sound Python AST positional
  `"--"` terminator checking.

- **Performance: `py-predictable-secret` prefilter and second-order store write pre-check**.
  Rewrote `secret-from-local-helper` in `py-predictable-secret.yaml` so weak
  `random`, `uuid`, and `hashlib` calls appear directly inside the `return`
  pattern, allowing Opengrep to skip unrelated files instead of backtracking
  across every function. Added a zero-sanitizer write pre-check in
  `crossfile._second_order` (using `BugClass.model_construct` and falling back
  cleanly whenever `prewalk.bounded` is non-empty) so clean stores skip the
  read-side walk while preserving per-class sanitizers and TS-to-Python flows.
  On cold `kicad-mcp-pro 4.20.1`, in-file scanning dropped from `139.31s` to
  `10.13s`, `crossfile.analyze` from `474.59s` to `216.00s`, and total wall time
  from `715.10s` to `325.20s` with identical findings.

- **Wave 12 P3 authz and Python web framework sources (`#45`, `#81`)**.
  Added `py-collection-without-owner-filter` (`CWE-862`) in `rowan2/authz.py`
  for login-only routes returning rows of owned models without a caller-derived
  filter, covering SQLAlchemy/Flask/Django ORM chains, multi-line query
  builders, raw SQL and cursor fetches, helper calls, and Django/DRF list views
  (`ListView`, `ListAPIView`, `ListCreateAPIView`) with branch-safe state
  merging and `IDOR_RULE` deduplication. Added the
  `py-model-chosen-owner-filter` (`CWE-639`) taint class for `llm_output` and
  `tool_param` values flowing into ownership keyword filters, Django `Q()`,
  SQLAlchemy/SQLModel column comparisons, and Core `table.c` expressions. Added
  six import-qualified or base-class-constrained Python `http_input` sources for
  `aiohttp.web`, `tornado`, `sanic`, `bottle`, `litestar` (excluding injected
  `dependencies={...}` parameters), and `falcon`, synced with
  `_PY_SOURCE_HINTS` and updated `unmodelled_packages` tests to use `pyramid`
  (`#45`).

- **Wave 11 P2/P3 recall and precision (`#87`, `#95`, `#97`, `#98`, `#113`)**.
  Added unkeyed `hashlib` derivation detection and helper-returned predictable
  secret tracking (`#87`), keeping CSPRNG inputs (with reassignment checks) and
  `metadata.get("session_id")` wrappers clean. Added dynamic Python dispatch for
  `self.commands[name](**args)` and `getattr(obj, name)(**args)` including
  reverse `calls_to()` indexing and reassignment invalidation (`#95`). Added
  deterministic sampling of up to `MAX_TARGETS` source-bearing `override` edges
  on wide `self`/`this` calls while keeping `bounds_hit` (`#97`). Extended
  fixed-host URL prefix sanitizers to constants that already carry a trailing
  separator (`https://r.jina.ai/`) while rejecting backslashes and whitespace
  (`#98`). Added the Python Cypher injection class (`py-cypher-injection`,
  `CWE-943`) with shared graph-import gating, narrowed receivers, and numeric
  cast sanitizers (`#113`).

- **Wave 10 P2 guards, injected callables, and SCA drift (`#11`, `#21`, `#23`, `#111`)**.
  Added Go multi-return error guard helpers (such as `(u, ip, error)`) with
  strict last-slot `error` verification and proven non-nil `if err != nil`
  return tracking including same-line `err = nil` rejection (`#11`). Added
  regression tests confirming Python `ABC`/`Protocol` and TypeScript
  `interface`/`abstract` calls past `MAX_TARGETS` count once in `bounds_hit`
  (`#21`). Enabled drift checking for Poetry `optional = true` registry
  dependencies against `poetry.lock` while skipping `path`/`git`/`url`,
  `uv.lock`-only optional entries, mixed lists, non-bool flags, and required
  PEP 621 deps (`#23`). Resolved Python constructor-injected callable
  attributes (`self.execute = fn`) as fresh `dispatch` edges without cache
  staleness (`#111`).

- **Wave 9 P2 recall and precision (`#48`, `#94`, `#100`, `#101`, `#110`, `#112`)**.
  Tightened `py-langchain-invoke` with import-resolved `$CTOR` checks, scoped
  LCEL pipe matching, separated local vs `self.$ATTR` arms, and `boto3` Lambda
  client exclusions (`#48`). Extended Jinja2 `Environment.from_string` tracking
  to `self.$ATTR`, class bodies, and subclasses whose `__init__` does not
  rebind the attribute (`#94`). Added a regression test confirming denylist URL
  validators do not suppress SSRF (`#100`). Added `urllib.request.urlretrieve`,
  `urllib3`, `http.client`, `aiohttp.request`, and `httplib2` SSRF sinks with
  constructor-only checks for fixed-host connection pools (`#101`). Extended
  Python SQL sinks to async `exec`, `fetch*`, and `copy_from_query` methods with
  keyword query args (`#110`). Added `python-multipart` `on_file` callback
  sources (keyword, positional, `FormParser`, and method callbacks) and
  `UPLOAD_KEEP_FILENAME` traversal sinks guarding falsy dirs, rebinding, and
  sequential parser reuse (`#112`).

- **JS/TS object-literal field sensitivity and conditional path guards**.
  Cross-file TS/JS analysis now tracks object-literal property spans and
  per-function field reads/mutations so unrelated tainted fields (such as `model`
  next to `cwd`) do not smear across object arguments or return objects, while
  staying conservative on spreads, computed keys, getters, mutations, aliasing,
  and cross-argument calls. Path guards now recognize conditional
  `path.resolve`/`path.normalize` expressions (when both arms collapse and are
  non-bare-root) and single-variable object returns (`{ valid: true, resolved }`).

- **Recall, stores, and CLI grouping (`#75`, `#78`, `#82`, `#96`, `#102`)**.
  Added `module-dict` and `local-file` second-order stores with forward scope
  walking and `+` read/write modes. Added GitPython argument-injection and
  repo-path rules, plus `#82` rule coverage (case-insensitive SVG/XHTML XSS,
  `**dict` and factory XXE, manual JWT decode, anchored header `==` checks,
  bare `token` query params with auth headers, plain HTTP LLM POST endpoints,
  and Django settings table updates). Collapsed `> 3` `py-error-exposure` groups
  into one summary block in text output (JSON and SARIF unchanged).

- **Performance and peak memory (`#62`, `#148`)**. `authz.py` now streams AST
  indexing with a bounded LRU tree cache instead of holding every file tree in RAM.
  `resolve_py.py` skips LSP calls for unshadowed Python builtins and ignores
  unrelated `super().__init__()` edges. Opengrep pre-excludes deeply nested Python
  files that would hit parser depth limits. Added parallel cross-file search,
  `--file-timeout`, and `--no-crossfile`.

- **MCP and agent recall (`#103`, `#104`)**. Indirect Python MCP registrations
  (`mcp.tool(...)(fn)`, `mcp.tool(fn)`, helper registrars) and nested cross-file
  callbacks now propagate taint. Added the JS/TS WebSocket message source and
  `node-pty` spawn sink. The finding `Entry` schema now covers indirect MCP tool
  names, FastAPI body model `required_fields`, and in-process agent tools.

- **Authz, IDOR, and Mass Assignment (`#79`, `#80`, `#123`, `#124`)**. Login checks
  are isolated per root app with scoped middleware (ignoring `OPTIONS`/`HEAD`
  preflights). Added Starlette `Route`/`Mount` lists with `@requires` scopes and
  class-scoped Flask `self._app` apps. Expanded IDOR checks to cover handler-body
  IDs, caller fallbacks, tightened join-table ownership, and `.all()` reads. Added
  the Python Mass Assignment rule class (`py-mass-assignment`, `CWE-915`) with
  allowlist and non-ORM schema unpack guards.

- **Second-order stores, CLI, and guards (`#74`, `#85`, `#86`, `#125`)**. Raw SQL
  reads and writes now pair with ORM models by declared table name (`__tablename__`,
  Django `Meta.db_table`, and SQLModel `table=True`). The text report groups
  findings sharing a sink with the routes that reach it (JSON and SARIF stay
  unchanged). Added support for returning filename-cleaner helpers with raising
  containment checks, hardened Python path-raiser and `CWE-15` dict-comp allowlist
  guards, and repaired dropped Python parenthesis spans in flow snippets. Fixed-host
  TS SSRF templates now allow literal ports, bracketed IPv6 hosts, and port-named
  `process.env.*` vars, and TS path guards handle ternary separator-terminated
  roots.

- **Opengrep engine bumped from v1.31.0 to v2.1.0**. `rowan install-engine` now
  defaults to Rowan's private versioned directory
  (`~/.local/share/rowan/engines/opengrep/<version>`) so it never overwrites
  existing `~/.local/bin` or `~/.opengrep` installs. Discovery checks `--version`
  and rejects non-2.x binaries with a clear error message.

- **Code execution sinks for Hugging Face `kernels` and native libraries** (Python).
  Added `hf-kernels` (local kernel loaders, lockfile paths, `trust_remote_code`,
  `allow_all_kernels`, and tainted Hub `revision=`) and `native-library-load`
  (`ctypes` loaders, `torch.ops.load_library`, `torch.classes.load_library`,
  `tvm_ffi.load_module`).

- **SSRF through MCP client transports** (Python). The URL passed to the MCP SDK's
  `streamablehttp_client`, `streamable_http_client`, `sse_client` or
  `websocket_client` (first positional or `url=`) is now an SSRF sink. Gateways and
  agent hosts that connect to a user-supplied or stored MCP server URL were silent
  before.

- **SSRF through a client's base_url or proxy** (Python). `httpx.Client` and
  `httpx.AsyncClient` with a tainted `base_url=`, `proxy=` or `proxies=`, and requests
  calls with a tainted `proxies=`, now report: either one picks where the request goes
  even when each call's URL is fixed.

- **A Queue named `requests` is not the requests module** (Python SSRF). A call such
  as `requests.put(item)` through a name spelled `requests` or `httpx` is no longer an
  SSRF sink when the name is a local of the enclosing function and every binding of it
  there builds a container or standard queue (`requests: Queue[...] = Queue()`, a list,
  dict or set display). Anything else still reports: a module-level name (another module
  can rebind it), a parameter, None or another value, any import
  of the name in the file, `global` or `nonlocal` of it, a star import, setattr,
  sys.modules, globals(), vars(), exec, eval or import_module.

- **SSRF through an API client class** (Python). `self.client.get(url)` now reports
  when the class binds `self.client` to `requests.Session`, `httpx.Client`,
  `httpx.AsyncClient` or `aiohttp.ClientSession` in a method such as `__init__` or in
  its class body, or a base class in the same file does and the subclass does not bind
  the attribute again. Before, the client had to be built in the same function.

- **Model files: Hayward 1.2.5 to 1.18.3** (lockfile; `pyproject.toml` already allowed
  it). Fewer false alarms on real Hugging Face models (numpy scalars, tokenizer
  regexes, spaCy vocabularies, joblib arrays, PNG metadata, large uncompressed torch
  members). Scanner-evasion gadgets (`logging.config`, `torch.hub`, `code`,
  `importlib.import_module` of a denied module and others) are now critical, not
  high. New: a chat template that writes a shell command into the conversation
  (`MFV-HF-005`, `MFV-GGUF-006`), reported at pattern tier like any Hayward rule
  Rowan has no entry for.

- **The answer of a request to a fixed host is no longer the user's** (Python). Input
  sent only in the body, params or headers of an HTTP request does not choose what the
  host answers, so a URL in the answer (`requests.post(CONTROLLER, json={"model":
  m}).json()["address"]`) no longer makes the next request an SSRF. Covers requests and
  httpx functions and clients built from requests.Session, httpx.Client / AsyncClient
  and aiohttp.ClientSession, through wrappers that return the answer. Still flagged:
  the answer of a request whose URL, proxy or base_url is tainted, and a value only
  named like a request (`d.get(k, tainted)`). A model's reply is still its own
  llm_output source.

- **MCP host and transport read from a config class.** A setting read on a config
  class itself (`Config.HOST`, with `class Config: HOST = os.environ.get("HOST",
  "0.0.0.0")`), Flask's documented config pattern, now resolves to the class's own
  value, also when the class is imported inside the serving function. Before, only an
  instance (`cfg = Config()`) was followed, so an MCP server bound this way to
  0.0.0.0 was not reported.

- **Three Origin checks, opt in (`--more-checks`) until measured** (CWE-346). A local
  server that means to refuse web pages often checks the Origin badly, and then any page
  the user opens can send it requests, including MCP tool calls on 127.0.0.1.
  `py-origin-prefix-check` and `ts-origin-prefix-check` report an Origin or Referer
  checked by prefix or substring (`origin.startswith("http://localhost")` lets
  `http://localhost.attacker.example` through). `ts-mcp-http-no-origin-check` reports a
  Node `createServer` handler that answers MCP on `/mcp` and never mentions the Origin
  or a credential. Not covered yet: a handler passed by name, Express and the MCP SDK
  transports, and a handler whose credential check is present but off by default.

- **Low-level MCP servers with no auth** (route permission check, CWE-306, rule
  `py-mcp-http-without-auth`): an MCP server wired into a Starlette app by hand
  through the SDK's `SseServerTransport` or `StreamableHTTPSessionManager` and served
  by `uvicorn.run` or `uvicorn.Config` on a non-loopback host. Not reported when a
  route is wrapped in an auth-named call such as `RequireAuthMiddleware`, a route
  handler checks a token, or the app has a middleware that refuses requests. The app
  and the host may be local names (`host = os.getenv("HOST", "0.0.0.0")`). Seen in
  mysql-mcp-server 0.4.1 (held-out set 5). Pattern match, medium at most.

- **Starlette's `AuthenticationMiddleware` no longer hides MCP custom routes.** It
  sets `request.user` and lets every request through, so a FastMCP custom write route
  with no auth check is now reported even when the app adds it (jupyter-mcp-server
  1.0.2, held-out set 5). A middleware class in the repo whose code answers 401 or 403
  now counts as auth for the MCP rules, whatever it is named, so the fixed 1.0.3 is
  not reported. A repo's own class named `AuthenticationMiddleware` still counts by
  its name.

- **A tainted key no longer taints what it looks up.** `d[k]` is tainted when `d` is,
  not when only `k` is: a key picks which stored value comes back, so a user choosing an
  entry of the operator's config (`CONF[name]["url"]`) does not choose the URL. Set as
  Opengrep's `taint_assume_safe_indexes` on every taint rule, all languages. Still
  flagged: a tainted container (`request.json["url"]`, `parts[0]`), a value stored
  under a key and read back, and a sink on the key itself. A `.get(k)` call is not
  covered yet.

- **Opengrep runs no longer leave temp files behind.** Opengrep removes its `semgrep-*`
  folders only on a clean exit, so every run killed at the time limit left them in
  `/tmp`. On a host whose `/tmp` is a small RAM disk, thousands of them filled it and
  later scans failed with `Disk quota exceeded`. Each run now gets its own temp folder,
  removed when the run ends, including after a timeout.

- **A cross-file run that fails no longer throws the whole scan away.** On a busy
  host, Opengrep sometimes exited 0 with no usable output partway through a cross-file
  walk, and the scan stopped with `opengrep exited 0` and no report, after hours of
  work. Such a run (no result object, or an exit code that is never a result) is now
  dropped like one that timed out: the scan finishes and counts it in
  `runs_timed_out`, whose description and warning now say "timed out or failed".
  Rules Opengrep rejects still stop the scan.

- **A lookup in a fixed map is no longer flagged** (Python guard check). A value read
  from a module-level dict whose keys and values are constants and that nothing
  changes (`MAP[k]`, `MAP.get(k)`, `MAP.get(k, "constant")`) is one the code chose,
  whatever key the caller sent, so `__import__(f"pkg.{MODULES[name]}")` is safe. The map
  may be picked through a local name (`m = A if x else B`), and a constant collection
  copied into a local that is only read still counts as constant for the existing
  allow-list checks. Still flagged: `.get(k, k)`, a map changed anywhere (including
  through a local), values that are not constants, `**` spreads, the key used outside
  the lookup, and the value reassigned after it.

- **More checks recognized as guards** (fewer false positives, each with near-miss
  cases that stay reported):
  - Python: a check helper called as a statement on `cls`, on `self` or on the class
    by name now counts when it is a `@classmethod` or `@staticmethod`, not only a
    plain method on `self`.
  - Python: "relative and no `..`" (`if os.path.isabs(p) or ".." in p: raise`, or
    `Path(p).is_absolute()` and `".." in Path(p).parts`). Absolute must be ruled out
    for `\` as well as `/`, as for the separator check, so `p.startswith("/")` alone
    is still no guard.
  - TypeScript: a prefix or base built from other constants when the module loads
    (`const PREFIX = ROOT + path.sep`, `` `${ROOT}/` ``).
  - TypeScript and Go: equality to a constant is a one-element allow-list, and an
    "or" holds when each part does, so `!p.startsWith(PREFIX) && p !== ROOT` guards.
  - TypeScript and Go: a check on one field (`req.ID`, `body.id`) guards a sink that
    reads only that field. In Go a struct decoded with `json.Decode(&req)`,
    `Unmarshal`, `Scan` or a gin, echo or fiber binder before the check is written
    only during that call; any other `&req` may be written later, so it is not.
  - Go: `filepath.Join(base, filepath.Clean("/" + x))` is a sanitizer
    (`go-filepath-clean-rooted`). Cleaning a rooted path drops every `..`. Used on
    its own, as the base, or with `path.Clean`, it is not.

- **Test, example, script and docs code is rated Low at most.** A flow whose every file
  is in such a folder (`tests`, `examples`, `samples`, `demos`, `docs`, `scripts`,
  `benchmarks` and kin, at any depth) or in a file named as a test (`test_x.py`,
  `x_test.go`, `x.test.ts`) keeps its base severity but is capped at Low, and the text
  report says why. One shipped file on the flow keeps the full rating, and
  `--fail-on high` no longer fails on the rest.

- **Flows from a downloaded Hub model are one level down** (`source-chooser`
  assumption). A source spec may now say what Rowan assumes about who chooses its
  value (`assumes:`), and every flow from it carries that as an assumption at its
  source line. The Hugging Face Hub download source has one: a repo id that is not a
  literal is usually the operator's own flag or config value, so loading that model is
  High, not Critical. A repo id from a request or tool call is still its own Critical
  finding from that source.

- **Fix**: a large repo no longer goes unanalyzed when one Opengrep run hits the time
  limit. The in-file pass gave every file to one run (the list was split only at 100 KB
  of paths), so a run that ran past 600 s lost every file and the scan exited 2 with
  "no file was analyzed". In-file runs now hold 500 files at most, and a timed-out run loses
  only its own. `rowan scan --timeout SECONDS` sets the time limit (default 600).

- **Auth skipped while its secret is unset** (route permission check, CWE-306, rule
  `py-auth-skipped-when-secret-unset`): an auth check that lets every request through
  when its key or secret is not configured, where that secret ships empty, so the app
  is open unless the operator sets it. Two forms: `if not api_key: return True` before
  the key is compared, and `if secret:` around a compare-and-reject with nothing that
  refuses otherwise. The default is read from an env lookup (`os.getenv`,
  `os.environ.get`) or from the config class fields of that name (`""`, `None`, or
  `Field(default=None)`). A check that fails closed (any error status or raise when the
  secret is missing) is not reported. Seen in two unrelated apps in held-out sets 4
  and 5. Pattern match, medium at most.

- **The web route permission check now runs by default** (#99). Missing auth was the
  most common bug class in the held-out CVE sets, and a default scan reported none of
  it. The check (admin routes, owner checks, routes with no login, MCP servers with no
  auth) is still pattern matching, medium severity at most. `--no-authz` turns it off;
  `--authz` is still accepted. The MCP server's `scan` runs it too.

- **Fix**: a cross-file run that hits the time limit is now reported (#121). It dropped
  the step it was for, which can be a whole round, and showed only as one more
  resource bound, so a scan on a slower machine found 3 of 13 flows and looked clean.
  Each language's coverage now has `runs_timed_out`, the text report shows it, and the
  scan warns on stderr in every format. The exit code does not change. The MCP server's
  `check_flow` answer says so too, with `repo_runs_timed_out`.

- **Fix**: an AI tool argument finding (`tool_param`) now starts at the tool's parameter
  (#119). The source was a use of the parameter inside the function, often on the sink
  line, so a validator could not tell which tool to call; it stays in the flow as the
  next step. A FastMCP tool that passes its argument on in its body now also gets the
  argument in its `mcp` entry (`field`). Finding ids do not change.

- **MCP server with no auth** (`--authz`, CWE-306, #108): two new rules for FastMCP
  servers (the MCP SDK's and fastmcp). `py-mcp-http-without-auth`: a server served over
  HTTP (`run(transport="http"/"streamable-http"/"sse")`, or its HTTP app under
  uvicorn) on a non-loopback host, with no `auth=`, `token_verifier=` or
  `auth_server_provider=`. `py-mcp-custom-route-without-auth`: a `custom_route` that
  takes writes, is not a public path and whose handler checks no auth; the server's
  auth never covers custom routes. The route finding carries `entries`. A host is read
  as a literal or an environment default; a server whose host or transport comes
  through a config object, or whose route handler is not found by name, is not seen.

- **Fix**: route paths (in `entries` and `--authz`) missed the prefix in two common
  layouts (#114). A FastAPI router built and returned by a function
  (`app.include_router(get_items_router(), prefix="/api/v1/items")`) now gets the
  prefix. A Flask-RESTX Namespace now serves at `/<name>` unless given `path=`, and
  `api.add_namespace(ns, path=...)` and the `Api`'s own `prefix=` now apply. A
  Namespace added in a loop, or on an `Api` subclass, still gets only its own path.
- **Fix**: `--authz` crashed when an owner check sat inside a `while` loop (#107). A
  `while` loop's body now counts like a `for` loop's: it may not run, so a check there
  does not cover every request.
- **Fix**: an unexpected error during `rowan scan` now exits 2 with a one-line message
  after the traceback. It exited 1, which CI reads as a `--fail-on` match.
- **Missing login check** (`--authz`, rule `py-route-without-login`, CWE-306): a
  FastAPI or Flask route with no login in an app whose routes mostly require one. A
  route that may check auth in a way Rowan does not model (an API key header, a
  session read, a guard named for access, a hook whose body checks auth), a route
  meant to be public (sign-in, health, docs), and an app with an auth middleware are
  left out. The finding carries the route's `entries`, so a validator can call it
  without a login.
- **Fix**: a scan where no source file could be analyzed (for example every file hit
  the time limit on a busy machine) now exits 2 with a message on stderr. It exited 0
  with no findings, which looked like a clean result (#92). The report is still
  written.
- **Fix**: on macOS, stopping a stuck language server or TypeScript extractor no
  longer crashes the scan when the process group is already exiting (#93).
- **Finding entries**: a web finding inside a Flask, FastAPI or Django route now says
  how an attacker reaches its source (`entries`): methods, the full path with blueprint
  and router prefixes, and the request field and its location when the flow shows
  which. Validators such as ai-red use it instead of re-deriving routes from source.
  An AI tool argument finding inside an MCP tool gets an `mcp` entry with the tool name
  the server serves (FastMCP `@tool(name=...)`, or the `call_tool` dispatcher branch).
  Router prefixes are followed through packages that re-export a router, and a FastAPI
  parameter typed as a model is the JSON body.
- **Fix**: a Flask `register_blueprint(bp, url_prefix=...)` now replaces the
  blueprint's own prefix, as Flask does (it was prepended), in route paths used by
  `--authz` and second-order store matching.

- **`exploit-confirmed` evidence tier**: a taint-flow finding that a validator proved
  live against a running copy of the app (ai-red's `validate --annotate`). A scan never
  produces it; it is accepted only with a `confirmed` record in the new `validation`
  field, which carries each validator verdict and is left out of a plain scan's output.
  Exploit-confirmed findings keep their full base severity, count as proven in the MCP
  server, and keep their code flow in SARIF.

## v2.0.0 (alpha)

Complete rewrite of Rowan (`rowan2`) around deterministic taint evidence, language-specific call-graph resolvers, and honest coverage reporting.

- **Cross-file taint analysis** across Python (`basedpyright` LSP), TypeScript/JavaScript (TypeScript compiler), and Go (`tree-sitter-go`), with parameter/return/field summaries, callback and threadpool propagation (`run_in_threadpool`, `add_task`, `to_thread`), `typing.Protocol` dispatch, and second-order store tracking (`stores.yaml`).
- **Dominating AST guard verification** (`rowan2.guards`) across Python, TypeScript/JavaScript, and Go, including helper guards across call edges, path containment checks (`resolve`, `is_relative_to`, `commonpath`, `startswith`), suffix/extension checks, and URL host checks.
- **Agent trust boundary linking** (`rowan2.agents`): joins untrusted prompt flows with privileged tool execution reachability.
- **AI & web framework input coverage**: FastAPI (including `Annotated`), Flask, Django/DRF, Gradio, Streamlit, Chainlit, MCP tool inputs, and major LLM SDKs.
- **Agent tool arguments as sources** (`tool_param`): OpenAI Agents SDK `@function_tool` and CrewAI `@tool` join LangChain, MCP and Pydantic AI tools, and so does a function named by a same-file OpenAI or Anthropic tool schema (`{"name": ..., "parameters"|"input_schema": ...}`) that a dispatcher calls by name.
- **Opt-in route authorization check** (`--authz`): reports Go Gin, FastAPI, and Flask admin/internal routes guarded only by a login check (`CWE-862`), and records read or changed by a request id with no owner check (IDOR, `CWE-639`) in FastAPI, Flask, Flask-RESTful/RESTX, Django, and Django REST framework.
- **Opt-in dependency CVE & reachability check** (`--sca`): queries OSV.dev (the only network call in `rowan scan`) and checks whether vulnerable symbols are called and reachable by tainted input.
- **Model artifact scanning** (`rowan check-model` and `rowan scan`): static validation of pickle, PyTorch, GGUF, safetensors, ONNX, Keras, and TensorFlow files via Hayward.
- **Evidence tiers & coverage honesty**: every finding carries its `EvidenceTier` (`taint-flow`, `artifact-verified`, `pattern-only`) and explicit assumptions; every scan reports parsed/failed files, resource bounds hit, unresolved calls, and unmodelled Python packages.
