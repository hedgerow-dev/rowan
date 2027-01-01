"""The cross-file layer on TypeScript (rowan2.crossfile through rowan2.scan, edges
from rowan2.resolve_ts).

Each case under fixtures/crossfile_ts/ is scanned as its own repo. A vulnerable case
marks each expected sink line with `// expect: <source_kind>`; a case without markers
must stay clean. Without Opengrep or a Node runtime everything skips.
"""

import re
from functools import cache
from pathlib import Path

import pytest

from rowan2 import crossfile, opengrep, resolve_ts
from rowan2.resolve_ts import ResolverError, find_node
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import ScanResult, Severity, StepKind, to_canonical_json

FIXTURES = Path(__file__).parent / "fixtures" / "crossfile_ts"
EXPECT = re.compile(r"//\s*expect:\s*(\w+)")


def _have_node() -> bool:
    try:
        find_node()
    except ResolverError:
        return False
    return True


needs_engines = pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_node(),
    reason="needs Opengrep and a Node runtime (set ROWAN2_NODE)",
)


@cache
def _scan(case: str) -> ScanResult:
    return scan(FIXTURES / case, load_rules())


def _expected(case: str) -> set[tuple[str, int, str]]:
    marks = set()
    for f in sorted((FIXTURES / case).rglob("*.ts")):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = EXPECT.search(line)
            if m:
                marks.add((f.relative_to(FIXTURES / case).as_posix(), n, m.group(1)))
    return marks


def _got(result: ScanResult) -> set[tuple[str, int, str]]:
    return {(f.sink.file, f.sink.line, f.source_kind.value) for f in result.findings}


def _files(finding) -> list[str]:
    out: list[str] = []
    for step in finding.flow:
        if not out or out[-1] != step.file:
            out.append(step.file)
    return out


@needs_engines
@pytest.mark.parametrize(
    "case",
    [
        "two_file",
        "typed_receiver",
        "reexport",
        "safe_twin",
        "name_match",
        "lookup_result",
        "override_interface",
        "override_abstract",
        "rest_param",
    ],
)
def test_case_finds_exactly_the_marked_sinks(case):
    assert _got(_scan(case)) == _expected(case)


@needs_engines
def test_two_file_flow_walks_source_to_sink_through_the_call():
    (f,) = _scan("two_file").findings
    assert f.rule == "ts-command-injection.http_input"
    assert _files(f) == ["app.ts", "shell.ts"]
    assert f.flow[0].kind == StepKind.source
    assert f.flow[-1].kind == StepKind.sink
    assert [s.note for s in f.flow if s.note] == ["argument to shell.runShell"]
    assert f.assumptions == []
    assert f.severity == Severity.critical


@needs_engines
def test_typed_receiver_picks_the_receivers_class():
    # Two classes have a `usage` method; only DiskService's reaches a shell.
    (f,) = _scan("typed_receiver").findings
    assert _files(f) == ["app.ts", "service.ts"]
    assert [s.note for s in f.flow if s.note] == [
        "argument to service.DiskService.usage",
        "argument to service.DiskService.run",
    ]


@needs_engines
def test_reexport_is_followed_to_the_definition():
    (f,) = _scan("reexport").findings
    assert _files(f) == ["app.ts", "lib/files.ts"]
    assert [s.note for s in f.flow if s.note] == ["argument to lib.files.readWorkspace"]


@needs_engines
def test_name_match_edge_adds_an_assumption_and_lowers_severity():
    (f,) = _scan("name_match").findings
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [("name-match-call", "app.ts", 9)]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
def test_interface_call_reaches_the_implementation_with_an_assumption():
    (f,) = _scan("override_interface").findings
    assert _files(f) == ["app.ts", "shell.ts"]
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [("override-call", "app.ts", 8)]
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.high


@needs_engines
def test_this_call_looks_only_below_the_callers_class():
    # this.exec in Tool may run ShellTool's exec; in EchoTool it runs EchoTool's own, so
    # the /echo route reaches no shell.
    (f,) = _scan("override_abstract").findings
    assert (f.flow[0].file, f.flow[0].line) == ("app.ts", 9)
    assert _files(f) == ["app.ts", "base.ts", "tools.ts"]
    assert [(a.kind, a.file, a.line) for a in f.assumptions] == [("override-call", "base.ts", 5)]


def _concrete_base(root: Path) -> Path:
    (root / "store.ts").write_text(
        "export class Store {\n  save(x: string): string {\n    return x;\n  }\n}\n",
        encoding="utf-8",
    )
    (root / "shell.ts").write_text(
        'import { execSync } from "child_process";\n'
        'import { Store } from "./store.js";\n'
        "\n"
        "class ShellStore extends Store {\n"
        "  save(x: string): string {\n"
        "    return execSync(x).toString();\n"
        "  }\n"
        "}\n"
        "\n"
        "export function make(): Store {\n"
        "  return new ShellStore();\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "app.ts").write_text(
        'import express from "express";\n'
        'import { make } from "./shell.js";\n'
        "\n"
        "const app = express();\n"
        "\n"
        'app.get("/s", (req, res) => {\n'
        "  res.send(make().save(req.query.x));\n"
        "});\n",
        encoding="utf-8",
    )
    return root


@needs_engines
def test_a_sink_in_an_override_is_reached_however_many_overrides_there_are(tmp_path, monkeypatch):
    # Back from the sink in the override to the call is one edge: the cap on overrides
    # (crossfile.MAX_TARGETS) only stops the walk into all of their return values.
    root = _concrete_base(tmp_path)
    before = scan(root, load_rules())
    assert _got(before) == {("shell.ts", 6, "http_input")}
    monkeypatch.setattr(crossfile, "MAX_TARGETS", 0)
    after = scan(root, load_rules())
    assert _got(after) == _got(before)


@needs_engines
def test_a_bound_hit_only_on_an_override_path_is_not_a_gap(monkeypatch):
    monkeypatch.setattr(crossfile, "MAX_ROUNDS", 0)
    rules = load_rules()
    assert scan(FIXTURES / "override_interface", rules).coverage["typescript"].bounds_hit == 0
    assert scan(FIXTURES / "two_file", rules).coverage["typescript"].bounds_hit > 0


@needs_engines
def test_cross_file_scan_is_byte_identical_across_runs():
    rules = load_rules()
    first = to_canonical_json(scan(FIXTURES / "two_file", rules))
    second = to_canonical_json(scan(FIXTURES / "two_file", rules, cache=False))
    assert first == second


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_missing_node_is_a_coverage_gap(monkeypatch):
    monkeypatch.setenv("ROWAN2_NODE", "/nonexistent/node")
    result = scan(FIXTURES / "two_file", load_rules())
    assert result.findings == []
    # Every call counts as unresolved, by name tokens before a parenthesis: app.ts 4,
    # shell.ts 2 and its function declaration.
    assert result.coverage["typescript"].calls_unresolved == 7
    assert "typescript" not in result.engine_version


@needs_engines
def test_python_opaque_name_does_not_sanitize_typescript(tmp_path):
    # `join` is a repo function in Python, so its calls are opaque there. In TypeScript
    # `path.join` is a library call that passes the request's taint on to the sink.
    (tmp_path / "helpers.py").write_text("def join(parts):\n    return parts\n", encoding="utf-8")
    (tmp_path / "main.py").write_text(
        'from helpers import join\n\n\ndef main():\n    return join("a")\n', encoding="utf-8"
    )
    (tmp_path / "app.ts").write_text(
        'import express from "express";\n'
        'import path from "path";\n'
        'import { execSync } from "child_process";\n'
        "\n"
        "const app = express();\n"
        "\n"
        'app.get("/run", (req, res) => {\n'
        '  const cmd = path.join("/opt/tools", req.query.tool);\n'
        "  res.send(execSync(cmd).toString());\n"
        "});\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules())
    assert ("app.ts", 9, "http_input") in _got(result)


@needs_engines
def test_a_name_matched_call_does_not_hide_a_library_sink(tmp_path):
    # db is untyped, so db.query is matched by name to Store.query, the one repo method
    # of that name. That guess must not make `query` a repo call everywhere: here it is
    # pg's, and its SQL argument is a sink.
    (tmp_path / "app.js").write_text(
        'const express = require("express");\n'
        'const { Pool } = require("pg");\n'
        "\n"
        "const app = express();\n"
        "const pools = [new Pool()];\n"
        "\n"
        'app.get("/q", (req, res) => {\n'
        "  for (const db of pools) {\n"
        '    db.query("SELECT * FROM t WHERE x = \'" + req.query.x + "\'");\n'
        "  }\n"
        "});\n",
        encoding="utf-8",
    )
    (tmp_path / "store.js").write_text(
        "class Store {\n  query(q) {\n    return q.length;\n  }\n}\n\n"
        'function use() {\n  return new Store().query("x");\n}\n\n'
        "module.exports = { Store, use };\n",
        encoding="utf-8",
    )
    assert ("app.js", 9, "http_input") in _got(scan(tmp_path, load_rules()))


@needs_engines
def test_a_timed_out_source_search_counts_as_a_bound(tmp_path, monkeypatch):
    (tmp_path / "app.js").write_text(
        'const { exec } = require("child_process");\n'
        'const app = require("express")();\n'
        "app.get('/x', (req, res) => { exec('ls'); });\n",
        encoding="utf-8",
    )
    real = crossfile._run

    def run(binary, root, files, rules, timeout, jobs=1):
        if any(r["id"].startswith("xf-kind.") for r in rules):
            return None  # the source search hit its timeout
        return real(binary, root, files, rules, timeout, jobs=jobs)

    monkeypatch.setattr(crossfile, "_run", run)
    coverage = scan(tmp_path, load_rules()).coverage
    assert (coverage["javascript"].bounds_hit, coverage["typescript"].bounds_hit) == (1, 0)


@needs_engines
def test_minified_bundles_are_left_out_of_the_cross_file_layer(tmp_path, monkeypatch):
    """The in-file scan reports a minified bundle as not analyzed; the resolver, the
    source search and the rounds leave it out too, and it is counted once."""
    source = 'const app = require("express")();\napp.get("/", (req, res) => eval(req.query.c));\n'
    repo = tmp_path / "repo"
    (repo / "vendor").mkdir(parents=True)
    (repo / "app.js").write_text(source, encoding="utf-8")
    (repo / "vendor" / "app.min.js").write_text(source, encoding="utf-8")
    bundle = source.replace("\n", "") + "x = 1;" * 400 + "\n"
    (repo / "bundle.js").write_text(bundle, encoding="utf-8")
    assert sorted(resolve_ts.resolve_calls(repo, cache=False)[1]) == ["app.js"]
    seen = set()
    real = crossfile._run

    def run(binary, root, files, rules, timeout, jobs=1):
        seen.update(files)
        return real(binary, root, files, rules, timeout, jobs=jobs)

    monkeypatch.setattr(crossfile, "_run", run)
    result = scan(repo, load_rules())
    assert seen == {"app.js"}
    cov = result.coverage["javascript"]
    assert (cov.files_parsed, cov.files_failed, cov.bounds_hit) == (1, 2, 0)
    assert cov.failed_files == ["bundle.js", "vendor/app.min.js"]
    assert [f.sink.file for f in result.findings] == ["app.js"]


@needs_engines
def test_crossfile_ts_returning_path_helpers(tmp_path):
    (tmp_path / "helpers.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        'const ASSETS_DIR = "/srv/assets";\n\n'
        "function resolveAsset(dir, assetPath) {\n"
        "  const resolved = path.resolve(dir, assetPath);\n"
        "  const realDir = fs.realpathSync(dir);\n"
        "  const realResolved = fs.realpathSync(resolved);\n"
        "  if (!realResolved.startsWith(realDir + path.sep)) return null;\n"
        "  return realResolved;\n"
        "}\n\n"
        "function validatePathInProject(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        "  return { valid: true, resolved };\n"
        "}\n\n"
        "function validateLeaksRaw(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        "  return { valid: true, resolved, raw: targetPath };\n"
        "}\n\n"
        "function validateWithRel(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        '  return { valid: true, resolved, rel: path.relative("/other/deep", resolved) };\n'
        "}\n\n"
        "function validateWithCall(root, targetPath) {\n"
        "  const resolved = path.resolve(root, targetPath);\n"
        "  const normalizedRoot = path.resolve(root) + path.sep;\n"
        "  if (!resolved.startsWith(normalizedRoot)) {\n"
        "    return { valid: false };\n"
        "  }\n"
        '  return { out: path.join("/other", resolved, "sub") };\n'
        "}\n\n"
        "module.exports = { ASSETS_DIR, resolveAsset, validatePathInProject, validateLeaksRaw, validateWithRel, validateWithCall };\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const fs = require("fs");\n'
        'const express = require("express");\n'
        'const { ASSETS_DIR, resolveAsset, validatePathInProject, validateLeaksRaw, validateWithRel, validateWithCall } = require("./helpers");\n'
        "const app = express();\n\n"
        'app.get("/safe-asset", (req, res) => {\n'
        "  const p = resolveAsset(ASSETS_DIR, req.query.asset);\n"
        "  if (!p) return res.status(404).end();\n"
        "  res.send(fs.readFileSync(p));\n"
        "});\n\n"
        'app.get("/kept-asset-tainted-dir", (req, res) => {\n'
        '  const p = resolveAsset(req.query.dir, "a.png");\n'
        "  if (!p) return res.status(404).end();\n"
        "  res.send(fs.readFileSync(p));\n"
        "});\n\n"
        'app.get("/safe-validate", (req, res) => {\n'
        "  const v = validatePathInProject(ASSETS_DIR, req.query.target);\n"
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.resolved));\n"
        "});\n\n"
        'app.get("/kept-validate-tainted-root", (req, res) => {\n'
        '  const v = validatePathInProject(req.query.root, "a.txt");\n'
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.resolved));\n"
        "});\n\n"
        'app.get("/kept-validate-leaks-raw", (req, res) => {\n'
        "  const v = validateLeaksRaw(ASSETS_DIR, req.query.target);\n"
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.raw));\n"
        "});\n\n"
        'app.get("/kept-validate-with-rel", (req, res) => {\n'
        "  const v = validateWithRel(ASSETS_DIR, req.query.target);\n"
        "  if (!v.valid) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(v.rel));\n"
        "});\n\n"
        'app.get("/kept-validate-with-call", (req, res) => {\n'
        "  const v = validateWithCall(ASSETS_DIR, req.query.target);\n"
        "  res.send(fs.readFileSync(v.out));\n"
        "});\n",
        encoding="utf-8",
    )
    got = _got(scan(tmp_path, load_rules()))
    assert ("app.js", 9, "http_input") not in got
    assert ("app.js", 21, "http_input") not in got
    assert ("app.js", 15, "http_input") in got
    assert ("app.js", 27, "http_input") in got
    assert ("app.js", 33, "http_input") in got
    assert ("app.js", 39, "http_input") in got
    assert ("app.js", 44, "http_input") in got


@needs_engines
def test_crossfile_ts_ret_abs_and_nested_arg_not_suppressed(tmp_path):
    (tmp_path / "helpers.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        'const BASE = "/srv/base";\n'
        'const OTHER = "/srv/other";\n\n'
        "function resolveOther(p) {\n"
        '  if (!path.resolve(p).startsWith(BASE + "/")) return null;\n'
        "  return path.resolve(OTHER, p);\n"
        "}\n\n"
        "function readUnderOther(p) {\n"
        "  return fs.readFileSync(path.join(OTHER, p));\n"
        "}\n\n"
        "function wrapRead(p) {\n"
        '  if (!path.resolve(p).startsWith(BASE + "/")) return null;\n'
        "  return path.resolve(readUnderOther(p));\n"
        "}\n\n"
        "module.exports = { resolveOther, wrapRead };\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const fs = require("fs");\n'
        'const express = require("express");\n'
        'const { resolveOther, wrapRead } = require("./helpers");\n'
        "const app = express();\n\n"
        'app.get("/other", (req, res) => {\n'
        "  const p = resolveOther(req.query.p);\n"
        "  if (!p) return res.status(403).end();\n"
        "  res.send(fs.readFileSync(p));\n"
        "});\n\n"
        'app.get("/wrap", (req, res) => {\n'
        "  res.send(wrapRead(req.query.p));\n"
        "});\n",
        encoding="utf-8",
    )
    got = _got(scan(tmp_path, load_rules()))
    assert ("app.js", 9, "http_input") in got
    assert ("helpers.js", 12, "http_input") in got


@needs_engines
def test_cross_file_callback_inside_unresolved_try_catch(tmp_path):
    # Matches the git-mcp-server shape: server.tool(...) wraps the cross-file call
    # inside an inline arrow passed to an unresolved ErrorHandler.tryCatch helper.
    (tmp_path / "logic.ts").write_text(
        'import { execSync } from "child_process";\n\n'
        "export function gitLogLogic(params: { repo: string }): string {\n"
        '  return execSync("git log " + params.repo).toString();\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        'import { gitLogLogic } from "./logic.js";\n\n'
        "declare const ErrorHandler: { tryCatch(fn: () => Promise<string>): Promise<string> };\n"
        "declare const server: any;\n\n"
        'server.tool("git_log", {}, async (params: { repo: string }) =>\n'
        "  ErrorHandler.tryCatch(async () => {\n"
        "    return gitLogLogic(params);\n"
        "  })\n"
        ");\n\n"
        'server.tool("git_safe", {}, async (_params: { repo: string }) =>\n'
        "  ErrorHandler.tryCatch(async () => {\n"
        '    return gitLogLogic({ repo: "fixed" });\n'
        "  })\n"
        ");\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    got = _got(result)
    assert ("logic.ts", 4, "tool_param") in got
    assert all(f.flow[0].line != 12 for f in result.findings)


@needs_engines
def test_cross_file_callback_inside_array_foreach_and_three_file_chain(tmp_path):
    (tmp_path / "shell.ts").write_text(
        'import { execSync } from "child_process";\n\n'
        "export function runShell(cmd: string): string {\n"
        "  return execSync(cmd).toString();\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "mid.ts").write_text(
        'import { runShell } from "./shell.js";\n\n'
        "declare function tryCatch(fn: () => string): string;\n\n"
        "export function wrap(cmd: string): string {\n"
        "  return tryCatch(() => runShell(cmd));\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        'import express from "express";\n'
        'import { wrap } from "./mid.js";\n'
        'import { runShell } from "./shell.js";\n\n'
        "const app = express();\n\n"
        'app.get("/a", (req, res) => {\n'
        "  [1].forEach(() => {\n"
        "    runShell(req.query.cmd as string);\n"
        "  });\n"
        '  res.send("ok");\n'
        "});\n\n"
        'app.get("/b", (req, res) => {\n'
        "  res.send(wrap(req.query.cmd as string));\n"
        "});\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    flows = [_files(f) for f in result.findings if f.rule == "ts-command-injection.http_input"]
    assert ["app.ts", "shell.ts"] in flows
    assert ["app.ts", "mid.ts", "shell.ts"] in flows


@needs_engines
def test_object_literal_arg_field_sensitivity(tmp_path):
    """Unrelated tainted fields in JS/TS object literals must not smear into other
    fields, while tainted fields, spreads, computed keys, getters, mutations,
    closures, and cross-arg side effects stay reported."""
    (tmp_path / "helpers.js").write_text(
        'const fs = require("fs");\n'
        'const path = require("path");\n'
        "function mapOpts(o) {\n"
        "  return { a: o.flag };\n"
        "}\n"
        "function mutateOpts(o) {\n"
        "  o.cwd = o.model;\n"
        "}\n"
        "function getPath(p) {\n"
        "  return p;\n"
        "}\n"
        "function spawnSafe(options = {}) {\n"
        "  const { cwd, sessionId, model } = options;\n"
        "  const dir = path.join(cwd, sessionId);\n"
        "  fs.mkdirSync(dir, { recursive: true });\n"
        "  console.log(model);\n"
        "}\n"
        "function spawnWithReadHelper(options = {}) {\n"
        "  mapOpts(options);\n"
        "  fs.mkdirSync(options.cwd, { recursive: true });\n"
        "}\n"
        "function spawnDirectProp(options = {}) {\n"
        "  fs.mkdirSync(options.cwd, { recursive: true });\n"
        "  console.log(options.model);\n"
        "}\n"
        "function spawnMutated(options = {}) {\n"
        "  options.cwd = options.model;\n"
        "  fs.mkdirSync(options.cwd, { recursive: true });\n"
        "}\n"
        "function spawnPassedMutated(options = {}) {\n"
        "  mutateOpts(options);\n"
        "  fs.mkdirSync(options.cwd, { recursive: true });\n"
        "}\n"
        "function spawnRest(options = {}) {\n"
        "  const { cwd, ...rest } = options;\n"
        "  fs.mkdirSync(cwd, { recursive: true });\n"
        "  console.log(rest);\n"
        "}\n"
        "function spawnReassignedLocal(options = {}) {\n"
        "  let { cwd, model } = options;\n"
        "  cwd = model;\n"
        "  fs.mkdirSync(cwd, { recursive: true });\n"
        "}\n"
        "function spawnClosureSmuggle(options = {}) {\n"
        "  const { cwd, model } = options;\n"
        "  let dir = cwd;\n"
        "  const inner = () => {\n"
        "    dir = model;\n"
        "  };\n"
        "  inner();\n"
        "  fs.mkdirSync(dir, { recursive: true });\n"
        "}\n"
        "function spawnCrossArg(options = {}) {\n"
        "  const { cwd, model } = options;\n"
        "  mutateInto(cwd, model);\n"
        "  fs.mkdirSync(cwd, { recursive: true });\n"
        "}\n"
        "function spawnProtoKey(options = {}) {\n"
        "  fs.mkdirSync(options.toString, { recursive: true });\n"
        "}\n"
        "module.exports = {\n"
        "  getPath, spawnSafe, spawnWithReadHelper, spawnDirectProp, spawnMutated,\n"
        "  spawnPassedMutated, spawnRest, spawnReassignedLocal, spawnClosureSmuggle,\n"
        "  spawnCrossArg, spawnProtoKey,\n"
        "};\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const express = require("express");\n'
        "const {\n"
        "  getPath, spawnSafe, spawnWithReadHelper, spawnDirectProp, spawnMutated,\n"
        "  spawnPassedMutated, spawnRest, spawnReassignedLocal, spawnClosureSmuggle,\n"
        "  spawnCrossArg, spawnProtoKey,\n"
        '} = require("./helpers");\n'
        "const app = express();\n"
        'const PROJECT = "/srv/projects";\n'
        'app.post("/safe-unrelated", (req, res) => {\n'
        '  spawnSafe({ cwd: PROJECT, sessionId: "fixed", model: req.body.model });\n'
        '  res.send("ok");\n'
        "});\n"
        'app.post("/safe-single-local", (req, res) => {\n'
        '  const opts = { cwd: PROJECT, sessionId: "fixed", model: req.body.model };\n'
        "  spawnSafe(opts);\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/safe-absent-key", (req, res) => {\n'
        "  spawnDirectProp({ model: req.body.model });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/safe-read-helper", (req, res) => {\n'
        "  spawnWithReadHelper({ cwd: PROJECT, model: req.body.model, flag: true });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-cwd", (req, res) => {\n'
        '  spawnSafe({ cwd: req.body.cwd, sessionId: "fixed", model: "x" });\n'
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-two-repo-calls", (req, res) => {\n'
        "  const p = getPath(req.query.x);\n"
        '  spawnDirectProp({ cwd: p, model: "x" });\n'
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-session", (req, res) => {\n'
        '  spawnSafe({ cwd: PROJECT, sessionId: req.body.sid, model: "x" });\n'
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-spread", (req, res) => {\n'
        "  spawnSafe({ cwd: PROJECT, ...req.body });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-computed", (req, res) => {\n'
        "  const k = req.body.k;\n"
        "  spawnDirectProp({ cwd: PROJECT, [k]: req.body.v });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-getter", (req, res) => {\n'
        "  spawnDirectProp({ get cwd() { return req.body.x; } });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-mutated", (req, res) => {\n'
        "  spawnMutated({ cwd: PROJECT, model: req.body.model });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-passed-mutated", (req, res) => {\n'
        "  spawnPassedMutated({ cwd: PROJECT, model: req.body.model });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-rest", (req, res) => {\n'
        "  spawnRest({ cwd: PROJECT, model: req.body.model });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-reassigned-local", (req, res) => {\n'
        "  spawnReassignedLocal({ cwd: PROJECT, model: req.body.model });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-closure", (req, res) => {\n'
        "  spawnClosureSmuggle({ cwd: PROJECT, model: req.body.model });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-cross-arg", (req, res) => {\n'
        "  spawnCrossArg({ cwd: PROJECT, model: req.body.model });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-proto", (req, res) => {\n'
        "  spawnProtoKey({ toString: req.body.x });\n"
        '  res.send("ok");\n'
        "});\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    # Every safe route must produce zero flows into helpers.js.
    for safe_line in (10, 14, 15, 19, 23):
        assert not any(
            f.flow[0].file == "app.js" and f.flow[0].line in (safe_line - 1, safe_line)
            for f in res.findings
        ), f"unexpected flow from safe line {safe_line}: {res.findings}"
    # Every vulnerable / bypass route must still reach its sink in helpers.js.
    # Routes start at lines 26, 30, 35, 39, 43, 48, 52, 56, 60, 64, 68, 72, 76.
    src_lines = {f.flow[0].line for f in res.findings if f.flow[0].file == "app.js"}
    for label, expected_line in [
        ("bad-cwd", 27),
        ("bad-two-repo-calls", 31),
        ("bad-session", 36),
        ("bad-spread", 40),
        ("bad-mutated", 53),
        ("bad-passed-mutated", 57),
        ("bad-rest", 61),
        ("bad-reassigned-local", 65),
        ("bad-closure", 69),
        ("bad-cross-arg", 73),
        ("bad-proto", 77),
    ]:
        assert expected_line in src_lines, f"missing {label} (line {expected_line}) in {src_lines}"
    # Computed keys and getters are excluded from table["objects"] so field_values
    # falls back conservatively to None (whole-object taint).
    _, tables = resolve_ts.resolve_calls(tmp_path, cache=False)
    raw = (tmp_path / "app.js").read_bytes()
    obj_snippets = [raw[s:e] for s, e, _ in tables["app.js"]["objects"]]
    assert not any(b"[k]:" in snip for snip in obj_snippets)
    assert not any(b"get cwd(" in snip for snip in obj_snippets)


@needs_engines
def test_object_literal_return_field_sensitivity(tmp_path):
    """Returning { modifiedCommand, tempDir } where only modifiedCommand is tainted
    must not smear into callers reading tempDir via property access or destructuring."""
    (tmp_path / "images.js").write_text(
        'const path = require("path");\n'
        "async function handleImages(command, cwd) {\n"
        '  const tempDir = path.join(cwd, "tmp");\n'
        "  return { modifiedCommand: command, tempDir };\n"
        "}\n"
        "module.exports = { handleImages };\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const fs = require("fs");\n'
        'const express = require("express");\n'
        'const { handleImages } = require("./images");\n'
        "const app = express();\n"
        'const BASE = "/srv/base";\n'
        'app.post("/safe-prop", async (req, res) => {\n'
        "  const result = await handleImages(req.body.command, BASE);\n"
        "  fs.rmSync(result.tempDir, { recursive: true });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/safe-destr", async (req, res) => {\n'
        "  const { tempDir: safeDir } = await handleImages(req.body.command, BASE);\n"
        "  fs.rmSync(safeDir, { recursive: true });\n"
        '  res.send("ok");\n'
        "});\n"
        'app.post("/bad-cwd", async (req, res) => {\n'
        '  const { tempDir: badDir } = await handleImages("hi", req.body.cwd);\n'
        "  fs.rmSync(badDir, { recursive: true });\n"
        '  res.send("ok");\n'
        "});\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    got = _got(res)
    assert ("app.js", 8, "http_input") not in got
    assert ("app.js", 13, "http_input") not in got
    assert ("app.js", 18, "http_input") in got


@needs_engines
def test_object_literal_thermos_regressions(tmp_path):
    """Regressions for Wave 8 thermos findings: nested mutations/aliasing,
    template quotes, nested destructuring defaults, shared destr decls,
    setTimeout/IIFE/method-shadow callback smuggling, and non-literal returns."""
    (tmp_path / "helpers.js").write_text(
        'const fs = require("fs");\n'
        "function mutChain(opts) {\n"
        "  opts.a.push(opts.b);\n"
        "  fs.mkdirSync(opts.a, { recursive: true });\n"
        "}\n"
        "function mutAssign(opts) {\n"
        "  Object.assign(opts.a, opts.b);\n"
        "  fs.mkdirSync(opts.a, { recursive: true });\n"
        "}\n"
        "function mutAlias(opts) {\n"
        "  const alias = opts.a;\n"
        "  alias.cmd = opts.b;\n"
        "  fs.mkdirSync(opts.a.cmd, { recursive: true });\n"
        "}\n"
        "function tplQuote(opts) {\n"
        "  const msg = `can't ${opts.a}: ${opts}'`;\n"
        "  fs.mkdirSync(msg, { recursive: true });\n"
        "}\n"
        "function nestedDefault(opts) {\n"
        "  const { a: { b = opts.c } = {} } = opts;\n"
        "  fs.mkdirSync(b, { recursive: true });\n"
        "}\n"
        "function sharedDestr(opts) {\n"
        "  const { x } = someHelper(opts.b);\n"
        "  fs.mkdirSync(x || opts.a, { recursive: true });\n"
        "}\n"
        "function timerSmuggle(opts) {\n"
        "  let dir = opts.a;\n"
        "  setTimeout((v) => { dir = v; }, 0, opts.b);\n"
        "  fs.mkdirSync(dir, { recursive: true });\n"
        "}\n"
        "function iifeShadow(opts) {\n"
        "  ((safe) => { fs.mkdirSync(safe, { recursive: true }); })(opts.b);\n"
        "}\n"
        "function nonLiteralRet(command, cwd) {\n"
        "  const obj = makeObj(command, cwd);\n"
        "  return obj;\n"
        "}\n"
        "module.exports = {\n"
        "  mutChain, mutAssign, mutAlias, tplQuote, nestedDefault,\n"
        "  sharedDestr, timerSmuggle, iifeShadow, nonLiteralRet,\n"
        "};\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        'const fs = require("fs");\n'
        'const express = require("express");\n'
        "const {\n"
        "  mutChain, mutAssign, mutAlias, tplQuote, nestedDefault,\n"
        "  sharedDestr, timerSmuggle, iifeShadow, nonLiteralRet,\n"
        '} = require("./helpers");\n'
        "const app = express();\n"
        'const SAFE = "/srv/safe";\n'
        'app.post("/chain", (req, res) => { mutChain({ a: SAFE, b: req.body.b }); res.end(); });\n'
        'app.post("/assign", (req, res) => { mutAssign({ a: SAFE, b: req.body.b }); res.end(); });\n'
        'app.post("/alias", (req, res) => { mutAlias({ a: SAFE, b: req.body.b }); res.end(); });\n'
        'app.post("/tpl", (req, res) => { tplQuote({ a: SAFE, b: req.body.b }); res.end(); });\n'
        'app.post("/def", (req, res) => { nestedDefault({ a: {}, c: req.body.c }); res.end(); });\n'
        'app.post("/destr", (req, res) => { sharedDestr({ a: SAFE, b: req.body.b }); res.end(); });\n'
        'app.post("/timer", (req, res) => { timerSmuggle({ a: SAFE, b: req.body.b }); res.end(); });\n'
        'app.post("/iife", (req, res) => { iifeShadow({ a: SAFE, b: req.body.b }); res.end(); });\n'
        'app.post("/ret", (req, res) => {\n'
        "  const out = nonLiteralRet(req.body.cmd, SAFE);\n"
        "  fs.mkdirSync(out.tempDir, { recursive: true });\n"
        "  res.end();\n"
        "});\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    src_lines = {f.flow[0].line for f in res.findings if f.flow[0].file == "app.js"}
    for line in (9, 10, 11, 12, 13, 14, 15, 18):
        assert line in src_lines, f"missing regression flow from app.js:{line}, got {src_lines}"
    # Verify IIFE parameter binding maps `safe` to field `b` in fn_fields directly
    # (Opengrep itself does not trace taint across inline IIFE calls in Round 0).
    _, tables = resolve_ts.resolve_calls(tmp_path, cache=False)
    iife = next(r for r in tables["helpers.js"]["fn_fields"] if r[0] == "helpers.iifeShadow")
    opts_row = next(p for p in iife[2] if p[0] == "opts")
    assert ["safe", ["b"]] in opts_row[5]


@needs_engines
@pytest.mark.parametrize("kind", ["interface", "abstract"])
def test_wide_interface_and_abstract_calls_count_in_bounds_hit(tmp_path, kind):
    """Issue #21: TS interface and abstract class calls past MAX_TARGETS count
    once in bounds_hit with zero unresolved calls when their result reaches a sink."""
    count = crossfile.MAX_TARGETS + 2
    if kind == "interface":
        base = "interface Base { run(x: string): string; }\n"
        subs = "\n".join(
            f"class Sub{i} implements Base {{ run(x: string): string {{ return x; }} }}"
            for i in range(count)
        )
    else:
        base = "abstract class Base { abstract run(x: string): string; }\n"
        subs = "\n".join(
            f"class Sub{i} extends Base {{ run(x: string): string {{ return x; }} }}"
            for i in range(count)
        )
    (tmp_path / "app.ts").write_text(
        "import express from 'express';\n"
        "import { execSync } from 'child_process';\n"
        "const app = express();\n"
        + base
        + subs
        + "\napp.get('/q', (req, res) => {\n"
        + "  const b: Base = new Sub0();\n"
        + "  const y = b.run(req.query.q as string);\n"
        + "  execSync(y);\n"
        + "});\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules(), cache=False)
    cov = res.coverage["typescript"]
    assert cov.bounds_hit == 1
    assert cov.calls_unresolved == 0


@needs_engines
def test_cross_file_mcp_imported_tool_handlers(tmp_path):
    """Cross-file MCP handlers passed by identifier or switch dispatch keep tool_param taint."""
    (tmp_path / "sandbox.ts").write_text(
        'import { execSync } from "child_process";\n\n'
        "export async function stopSandbox({ container_id }: { container_id: string }) {\n"
        '  return execSync(`docker rm -f ${container_id}`).toString();\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "media.ts").write_text(
        "export async function fetchImageAsDataUrl(url: string) {\n"
        '  return fetch(url, { redirect: "follow" });\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "media_tool.ts").write_text(
        'import { fetchImageAsDataUrl } from "./media.js";\n\n'
        "export async function handleMediaTool(args: { url: string }) {\n"
        "  return fetchImageAsDataUrl(args.url);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "dispatch.ts").write_text(
        'import * as fs from "fs";\n\n'
        "export async function handleCallTool(request: { params: { name: string; arguments: { filePath: string } } }) {\n"
        "  switch (request.params.name) {\n"
        '    case "context_import": {\n'
        "      const { filePath } = request.params.arguments;\n"
        '      return fs.readFileSync(filePath, "utf8");\n'
        "    }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "safe_tool.ts").write_text(
        'import { execSync } from "child_process";\n\n'
        "export async function notATool(arg: string) {\n"
        "  return execSync(arg).toString();\n"
        "}\n"
        "export async function constTool(_arg: { cmd: string }) {\n"
        '  return execSync("echo ok").toString();\n'
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "server.ts").write_text(
        'import { stopSandbox } from "./sandbox.js";\n'
        'import { handleMediaTool } from "./media_tool.js";\n'
        'import { handleCallTool } from "./dispatch.js";\n'
        'import { notATool, constTool } from "./safe_tool.js";\n\n'
        "declare const server: any;\n"
        "declare const CallToolRequestSchema: any;\n"
        "declare const obj: any;\n\n"
        'server.tool("sandbox_stop", {}, stopSandbox);\n'
        'server.registerTool("fetch_media", {}, handleMediaTool);\n'
        "server.setRequestHandler(CallToolRequestSchema, handleCallTool);\n"
        'server.tool("const_tool", {}, constTool);\n'
        "obj.tool(123, notATool);\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, load_rules(), cache=False)
    got = _got(result)
    assert ("sandbox.ts", 4, "tool_param") in got, got
    assert ("media.ts", 2, "tool_param") in got, got
    assert ("dispatch.ts", 7, "tool_param") in got, got
    assert all(f.flow[-1].file != "safe_tool.ts" for f in result.findings), result.findings
