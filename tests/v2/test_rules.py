"""Tests for the v2 rule specs (rules2/), the Opengrep rule generator
(rowan2.rules) and the Opengrep runner (rowan2.opengrep)."""

import ast
import os
import re
import sys
import time
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from rowan2 import opengrep
from rowan2.resolve_py import LangserverError, find_langserver
from rowan2.rules import generate, load_rules
from rowan2.scan import scan
from rowan2.schema import EvidenceTier, StepKind, to_canonical_json

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "rules"

EXPECT = re.compile(r"(?:#|//)\s*expect:\s*(\w+)")
SOURCE_EXTS = tuple(ext for exts in opengrep.EXTENSIONS.values() for ext in exts)


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _minimal_rules(tmp_path: Path) -> Path:
    """A valid one-source, one-sink, one-sanitizer rules tree in tmp_path."""
    _write(
        tmp_path,
        "sources.yaml",
        """
sources:
  - id: src
    kind: http_input
    language: python
    reason: test
    opengrep: {pattern: flask.request.args}
""",
    )
    _write(
        tmp_path,
        "sanitizers.yaml",
        """
sanitizers:
  - id: quote
    language: python
    clears: [command]
    reason: test
    opengrep: {pattern: shlex.quote(...)}
""",
    )
    _write(
        tmp_path,
        "classes/cmd.yaml",
        """
id: cmd
language: python
cwe: CWE-78
base_severity: critical
sink_class: command
source_kinds: [http_input]
message: test
sinks:
  - id: os-system
    reason: test
    opengrep: {pattern: os.system(...)}
fixtures:
  vulnerable: [v.py]
  safe: [s.py]
""",
    )
    _write(tmp_path, "fixtures/v.py", "")
    _write(tmp_path, "fixtures/s.py", "")
    return tmp_path


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


# ── Spec validation ──────────────────────────────────────────────────────


def test_minimal_rules_load(tmp_path):
    rules = load_rules(_minimal_rules(tmp_path))
    assert [c.id for c in rules.classes] == ["cmd"]


@pytest.mark.parametrize("missing", ["vulnerable: [v.py]", "safe: [s.py]"])
def test_class_needs_vulnerable_and_safe_fixtures(tmp_path, missing):
    root = _minimal_rules(tmp_path)
    field = missing.split(":")[0]
    _edit(root / "classes/cmd.yaml", missing, f"{field}: []")
    with pytest.raises(ValidationError):
        load_rules(root)


def test_fixture_files_must_exist(tmp_path):
    root = _minimal_rules(tmp_path)
    (root / "fixtures/s.py").unlink()
    with pytest.raises(ValueError, match=r"s\.py"):
        load_rules(root, fixtures=root / "fixtures")


def test_shipped_specs_name_existing_fixtures():
    load_rules(fixtures=FIXTURES_DIR, opt_in=True)


def test_every_shipped_spec_entry_is_used_reasoned_and_unique():
    """Spec lint for issue #56, for the shipped specs.

    load_rules already rejects duplicate ids and missing reasons, and with
    a fixtures dir it rejects missing fixture files; this test makes those
    checks explicit for the shipped tree and adds the one that was missing:
    every source and sanitizer entry must reach at least one generated
    rule, and every class must have at least one generated rule (else its
    sinks and fixtures are dead). A reason must be more than whitespace:
    pydantic's min_length=1 alone would accept a single space.

    Limit, stated not hidden: this is generation reachability, not
    per-entry fixture attribution. A sink that shares a class with others
    is not proven here to be hit by a vulnerable fixture on its own; that
    would need one scan per entry (about 130x the fixture scan) and
    fixture-to-entry tags that do not exist yet. Class-level fixture
    coverage is already enforced end to end by test_vulnerable_fixture_found
    and test_safe_fixture_clean.
    """
    rules = load_rules(fixtures=FIXTURES_DIR, opt_in=True)
    ids = [s.id for s in rules.sources] + [s.id for s in rules.sanitizers]
    ids += [c.id for c in rules.classes] + [c.id for c in rules.checks]
    assert len(ids) == len(set(ids)), (
        f"duplicate spec ids: {sorted(set(i for i in ids if ids.count(i) > 1))}"
    )
    for entry in [*rules.sources, *rules.sanitizers]:
        assert entry.reason.strip(), f"{entry.id} has a blank reason"
    for cls in rules.classes:
        assert cls.fixtures.vulnerable, f"{cls.id} has no vulnerable fixtures"
        assert cls.fixtures.safe, f"{cls.id} has no safe fixtures"
        for sink in cls.sinks:
            assert sink.reason.strip(), f"{cls.id} sink {sink.id} has a blank reason"
    for check in rules.checks:
        assert check.reason.strip(), f"{check.id} has a blank reason"
    doc = yaml.safe_load(generate(rules))
    doc["rules"] = [r for r in doc["rules"] if r.get("mode") == "taint"]
    used_sources = {s for r in doc["rules"] for s in r["metadata"]["sources"]}
    used_sanitizers = {s for r in doc["rules"] for s in r["metadata"]["sanitizers"]}
    unused_sources = sorted(s.id for s in rules.sources if s.id not in used_sources)
    unused_sanitizers = sorted(s.id for s in rules.sanitizers if s.id not in used_sanitizers)
    assert not unused_sources, f"sources in no generated rule: {unused_sources}"
    assert not unused_sanitizers, f"sanitizers in no generated rule: {unused_sanitizers}"
    ruled_classes = {r["id"].rsplit(".", 1)[0] for r in doc["rules"]}
    dead_classes = sorted(c.id for c in rules.classes if c.id not in ruled_classes)
    assert not dead_classes, f"classes with no generated rule: {dead_classes}"


def test_unknown_source_kind_rejected(tmp_path):
    root = _minimal_rules(tmp_path)
    _edit(root / "sources.yaml", "kind: http_input", "kind: cookie_jar")
    with pytest.raises(ValidationError):
        load_rules(root)


def test_unknown_sink_class_in_clears_rejected(tmp_path):
    root = _minimal_rules(tmp_path)
    _edit(root / "sanitizers.yaml", "clears: [command]", "clears: [command, sql]")
    with pytest.raises(ValueError, match="sql"):
        load_rules(root)


def test_reason_is_required(tmp_path):
    root = _minimal_rules(tmp_path)
    _edit(root / "sources.yaml", "    reason: test\n", "")
    with pytest.raises(ValidationError):
        load_rules(root)


def test_duplicate_ids_rejected(tmp_path):
    root = _minimal_rules(tmp_path)
    _edit(root / "sanitizers.yaml", "id: quote", "id: src")
    with pytest.raises(ValueError, match="src"):
        load_rules(root)


def test_invalid_prefilter_rejected(tmp_path):
    root = _minimal_rules(tmp_path)
    _edit(
        root / "sources.yaml",
        "    opengrep: {pattern: flask.request.args}\n",
        "    opengrep: {pattern: flask.request.args}\n    prefilter: '[unclosed'\n",
    )
    with pytest.raises(ValidationError, match="prefilter"):
        load_rules(root)


def test_spec_licenses_and_notice_sync():
    specs_dir = Path(__file__).resolve().parents[2] / "rowan2" / "specs"
    notice_path = Path(__file__).resolve().parents[2] / "rowan2" / "data" / "NOTICE.txt"
    notice_text = notice_path.read_text(encoding="utf-8")

    # Word-bounded regexes so ordinary auth vocabulary (e.g. `Authorization: Bearer`)
    # does not false-positive on the banned Bearer security tool name.
    banned_text_re = re.compile(
        r"\b(?:gpl|lgpl|agpl|commons clause|semgrep rules license|findsecbugs|flawfinder"
        r"|nodejsscan|trail of bits|decurity|trufflehog|cc-by-nc|elv2)\b"
        r"|\bbearer\s+(?:rules?|sast|cli|scanner|security)\b|github\.com/bearer\b",
        re.IGNORECASE,
    )
    banned_provenance_re = re.compile(
        r"\b(?:gpl|lgpl|agpl|commons clause|semgrep rules license|semgrep registry"
        r"|opengrep rules|findsecbugs|flawfinder|nodejsscan|trail of bits|decurity"
        r"|bearer|trufflehog|cc-by-nc|elv2)\b",
        re.IGNORECASE,
    )

    for yaml_path in sorted(specs_dir.rglob("*.yaml")):
        text = yaml_path.read_text(encoding="utf-8")
        match = banned_text_re.search(text)
        assert match is None, f"banned license/source token {match.group(0)!r} in {yaml_path}"

    rules = load_rules(fixtures=FIXTURES_DIR, opt_in=True)
    for entry in [*rules.sources, *rules.sanitizers, *rules.classes, *rules.checks]:
        for prov in entry.provenance:
            assert prov.license in {"MIT", "Apache-2.0"}, (
                f"{entry.id} has disallowed license {prov.license!r}"
            )
            bad = banned_provenance_re.search(f"{prov.upstream} {prov.url}")
            assert bad is None, (
                f"{entry.id} provenance names banned source {bad.group(0)!r}: {prov.upstream}"
            )
            assert prov.upstream in notice_text, (
                f"{entry.id} upstream {prov.upstream!r} is missing from NOTICE.txt"
            )


# ── Generator ────────────────────────────────────────────────────────────


def test_generator_is_deterministic():
    first = generate(load_rules()).encode("utf-8")
    second = generate(load_rules()).encode("utf-8")
    assert first == second


def test_one_rule_per_class_and_source_kind():
    rules = load_rules()
    doc = yaml.safe_load(generate(rules))
    ids = [r["id"] for r in doc["rules"] if r.get("mode") == "taint"]
    pairs = {
        (c.id, s.kind.value)
        for c in rules.classes
        for s in rules.sources
        if s.kind in c.source_kinds
    }
    expected = sorted(f"{cls}.{kind}" for cls, kind in pairs)
    assert ids == expected
    assert "py-command-injection.http_input" in ids
    assert "py-command-injection.tool_param" in ids
    assert "py-command-injection.llm_output" in ids
    # Setting checks follow, one search rule each, after the taint rules.
    checks = [r["id"] for r in doc["rules"][len(ids) :]]
    assert checks == sorted(c.id for c in rules.checks)
    assert all("mode" not in r for r in doc["rules"][len(ids) :])


def test_sanitizers_apply_only_to_the_sink_classes_they_clear(tmp_path):
    root = _minimal_rules(tmp_path)
    _write(
        root,
        "classes/sql.yaml",
        (root / "classes/cmd.yaml")
        .read_text(encoding="utf-8")
        .replace("id: cmd", "id: sql")
        .replace("sink_class: command", "sink_class: sql"),
    )
    doc = yaml.safe_load(generate(load_rules(root)))
    by_id = {r["id"]: r for r in doc["rules"]}
    assert by_id["cmd.http_input"]["pattern-sanitizers"] == [{"pattern": "shlex.quote(...)"}]
    assert "pattern-sanitizers" not in by_id["sql.http_input"]


# ── End to end against Opengrep ──────────────────────────────────────────

needs_opengrep = pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")


def _expected_sinks(rel: str) -> set[tuple[str, int, str]]:
    """(file, line, source_kind) for every `# expect:` marker under a fixture."""
    path = FIXTURES_DIR / rel
    files = (
        [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.suffix in SOURCE_EXTS)
    )
    marks = set()
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = EXPECT.search(line)
            if m:
                marks.add((f.relative_to(FIXTURES_DIR).as_posix(), n, m.group(1)))
    return marks


def _findings_in(result, rel: str, class_id: str):
    """Findings of one class under a fixture. Another class may rightly fire
    on the same file (a command fixture can also hold a path traversal)."""
    return [
        f
        for f in result.findings
        if (f.rule == class_id or f.rule.startswith(class_id + "."))
        and (f.sink.file == rel or f.sink.file.startswith(rel + "/"))
    ]


def _mark(f) -> str:
    """What an `# expect:` marker names: the source kind, or `check` for a setting check."""
    return f.source_kind.value if f.source_kind else "check"


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


# Cross-file fixtures are only found when the call resolver runs.
needs_langserver = pytest.mark.skipif(
    not _have_langserver(), reason="no basedpyright-langserver (set ROWAN2_PYRIGHT)"
)


@pytest.fixture(scope="module")
def fixture_scan():
    rules = load_rules(opt_in=True)
    return rules, scan(FIXTURES_DIR, rules)


def _fixture_cases(kind: str):
    cases = []
    rules = load_rules(opt_in=True)
    for cls in [*rules.classes, *rules.checks]:
        for rel in getattr(cls.fixtures, kind):
            path = rel if kind != "pending" else rel.path
            marks = [needs_langserver] if "/cross_file/" in path and kind == "vulnerable" else []
            cases.append(pytest.param(path, cls.id, id=path, marks=marks))
    return cases


@needs_opengrep
@pytest.mark.parametrize(("rel", "class_id"), _fixture_cases("vulnerable"))
def test_vulnerable_fixture_found(fixture_scan, rel, class_id):
    _, result = fixture_scan
    expected = _expected_sinks(rel)
    assert expected, f"{rel} has no `# expect:` markers"
    got = {(f.sink.file, f.sink.line, _mark(f)) for f in _findings_in(result, rel, class_id)}
    assert expected <= got, f"missed: {sorted(expected - got)}"
    assert got <= expected, f"unexpected: {sorted(got - expected)}"


@needs_opengrep
@pytest.mark.parametrize(("rel", "class_id"), _fixture_cases("safe"))
def test_safe_fixture_clean(fixture_scan, rel, class_id):
    _, result = fixture_scan
    assert not _expected_sinks(rel), f"{rel} is safe but has `# expect:` markers"
    assert [(f.sink.file, f.sink.line, f.rule) for f in _findings_in(result, rel, class_id)] == []


@needs_opengrep
@pytest.mark.parametrize(("rel", "class_id"), _fixture_cases("pending"))
def test_pending_fixture_still_missed(fixture_scan, rel, class_id):
    """Known misses. When one starts passing, move it to `vulnerable`."""
    _, result = fixture_scan
    expected = _expected_sinks(rel)
    assert expected, f"{rel} has no `# expect:` markers"
    got = {(f.sink.file, f.sink.line, _mark(f)) for f in _findings_in(result, rel, class_id)}
    if expected <= got:
        pytest.fail(f"{rel} is now found; move it from pending to vulnerable")


@needs_opengrep
def test_findings_carry_taint_evidence(fixture_scan):
    rules, result = fixture_scan
    by_rule = rules.rules()
    checks = {c.id: c for c in rules.checks}
    assert result.findings
    for f in result.findings:
        if f.rule in checks:
            # A setting check: the matched line alone, pattern-only, medium at most.
            assert f.evidence_tier == EvidenceTier.pattern_only
            assert f.source_kind is None
            assert f.cwe == checks[f.rule].cwe
            assert [s.kind for s in f.flow] == [StepKind.sink]
            continue
        cls, kind = by_rule[f.rule]
        assert f.evidence_tier == EvidenceTier.taint_flow
        assert f.source_kind == kind
        assert f.cwe == cls.cwe
        assert f.flow[0].kind == StepKind.source
        assert f.flow[-1].kind == StepKind.sink
        assert all(s.kind == StepKind.propagate for s in f.flow[1:-1])
        assert all(not s.file.startswith("/") for s in f.flow)


@needs_opengrep
def test_coverage_lists_failed_files_by_name(tmp_path):
    _write(tmp_path, "ok.py", "import os\nos.system('uptime')\n")
    # A merge-conflict marker is a syntax error Opengrep reports. (Many others,
    # such as `def (:`, it silently recovers from; see rowan2/opengrep.py.)
    # Opengrep only parses a file whose text can match a rule, so it needs both.
    conflict = "import os\nfrom flask import request\n<<<<<<< HEAD\nos.system(request.args)\n"
    _write(tmp_path, "conflict.py", conflict)
    _write(tmp_path, "big.py", "import os\nos.system(x)\n" + "x = 1\n" * 200_000)
    result = opengrep.scan(tmp_path, load_rules())
    cov = result.coverage["python"]
    assert cov.files_parsed == 1
    assert cov.failed_files == ["big.py", "conflict.py"]
    assert cov.files_failed == 2
    assert cov.bounds_hit == 1


@needs_opengrep
def test_input_hash_never_holds_an_oversized_file_whole(tmp_path, monkeypatch):
    # A file over the size cap is not analyzed, but the input hash still covers it,
    # read in chunks: a multi-gigabyte file must not be loaded into memory at once.
    _write(tmp_path, "ok.py", "x = 1\n")
    _write(tmp_path, "big.py", "x = 1\n" * 200_000)
    rules = load_rules()
    real = Path.read_bytes

    def read_bytes(self):
        assert self.stat().st_size <= opengrep.MAX_TARGET_BYTES, f"read {self.name} whole"
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    first = opengrep.scan(tmp_path, rules).input_hash
    _write(tmp_path, "big.py", "x = 2\n" * 200_000)
    assert opengrep.scan(tmp_path, rules).input_hash != first


@needs_opengrep
def test_a_syntax_error_opengrep_recovers_from_is_not_counted_as_parsed(tmp_path):
    _write(tmp_path, "ok.py", "import os\nos.system('uptime')\n")
    _write(tmp_path, "broken.py", "import os\ndef (:\n    pass\nos.system('uptime')\n")
    cov = opengrep.scan(tmp_path, load_rules()).coverage["python"]
    assert cov.failed_files == ["broken.py"]
    assert cov.files_parsed == 1
    assert cov.bounds_hit == 0


@needs_opengrep
def test_scan_result_is_byte_identical_across_runs(fixture_scan):
    rules, first = fixture_scan
    second = scan(FIXTURES_DIR, rules)
    assert to_canonical_json(first) == to_canonical_json(second)


@needs_opengrep
def test_file_list_is_split_under_the_argv_budget(monkeypatch):
    rules = load_rules()
    whole = opengrep.scan(FIXTURES_DIR, rules)
    budget = 2000
    batches = []
    initial_files = []
    real_run = opengrep._run

    def run(binary, rules_file, root, files, timeout, jobs):
        batches.append(files)
        if Path(rules_file).name in ("rules.yaml", "stage1.yaml"):
            initial_files.extend(files)
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "ARGV_BYTES", budget, raising=False)
    monkeypatch.setattr(opengrep, "_run", run)
    split = opengrep.scan(FIXTURES_DIR, rules)
    assert len(batches) > 1
    assert all(sum(len(f.encode()) + 1 for f in b) <= budget for b in batches)
    languages = set(opengrep.EXTENSIONS)
    assert sorted(initial_files) == opengrep.discover(FIXTURES_DIR, languages)[1]
    assert to_canonical_json(split) == to_canonical_json(whole)


def test_discovery_skips_virtualenvs_build_output_and_symlinks(tmp_path):
    for rel in [
        "app.py",
        "pkg/ok.py",
        "env/pyvenv.cfg",
        "env/lib/python3.12/x.py",
        "build/lib/pkg/ok.py",
        "dist/z.py",
        "pkg/build/wheel.py",  # a source package named build, below the root
        "pkg/dist/meta.py",
        "node_modules/n.py",
        "pkg/site-packages/s.py",
        "pkg/__pycache__/c.py",
        ".venv/v.py",
        "outside/o.py",
    ]:
        _write(tmp_path, rel, "x = 1\n")
    (tmp_path / "pkg" / "link").symlink_to(tmp_path / "outside", target_is_directory=True)
    (tmp_path / "pkg" / "linked.py").symlink_to(tmp_path / "app.py")
    files = opengrep.discover(tmp_path, {"python"})[1]
    assert files == [
        "app.py",
        "outside/o.py",
        "pkg/build/wheel.py",
        "pkg/dist/meta.py",
        "pkg/ok.py",
    ]


def test_discovery_by_language(tmp_path):
    for rel in ["a.py", "b.ts", "c.tsx", "d.mts", "e.js", "f.mjs", "g.cjs", "node_modules/n.js"]:
        _write(tmp_path, rel, "x = 1\n")
    assert opengrep.discover(tmp_path, {"typescript"})[1] == ["b.ts", "c.tsx", "d.mts"]
    assert opengrep.discover(tmp_path, {"javascript"})[1] == ["e.js", "f.mjs", "g.cjs"]
    assert opengrep.discover(tmp_path, {"python", "javascript"})[1] == [
        "a.py",
        "e.js",
        "f.mjs",
        "g.cjs",
    ]


def test_typescript_rules_run_on_javascript_too():
    doc = yaml.safe_load(generate(load_rules()))
    languages = {r["id"].split(".")[0][:3]: r["languages"] for r in doc["rules"]}
    assert languages == {
        "py-": ["python"],
        "ts-": ["typescript", "javascript"],
        "go-": ["go"],
        "jav": ["java"],
        "kot": ["kotlin"],
    }


def test_kotlin_discovery_takes_sources_and_scripts(tmp_path):
    for rel in ["App.kt", "build.gradle.kts", "App.java", "notes.ktx"]:
        _write(tmp_path, rel, "x\n")
    assert opengrep.discover(tmp_path, {"kotlin"})[1] == ["App.kt", "build.gradle.kts"]


@needs_opengrep
def test_java_and_kotlin_use_jvm_resolver(tmp_path):
    _write(tmp_path, "App.kt", 'fun main() {\n    helper(1)\n    println("x")\n}\n')
    _write(tmp_path, "A.java", "class A {\n    void f() {\n        g();\n    }\n}\n")
    result = scan(tmp_path, load_rules())
    assert "tree-sitter-java" in result.engine_version
    assert "tree-sitter-kotlin" in result.engine_version
    assert result.coverage["kotlin"].files_parsed == 1
    assert result.coverage["java"].files_parsed == 1
    assert result.coverage["kotlin"].calls_unresolved == 0
    assert result.coverage["java"].calls_unresolved == 0


def test_go_vendor_skipped_only_beside_go_mod(tmp_path):
    for rel in ["go.mod", "main.go", "vendor/dep/dep.go", "web/vendor/lib.go"]:
        _write(tmp_path, rel, "package x\n")
    assert opengrep.discover(tmp_path, {"go"})[1] == ["main.go", "web/vendor/lib.go"]


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs file modes")
def test_an_unreadable_directory_is_skipped(tmp_path):
    _write(tmp_path, "a.py", "x = 1\n")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        assert opengrep.discover(tmp_path, {"python"})[1] == ["a.py"]
    finally:
        locked.chmod(0o755)


@needs_opengrep
def test_generated_go_files_are_reported_not_analyzed(tmp_path):
    source = (
        'package main\n\nimport (\n\t"net/http"\n\t"os/exec"\n)\n\n'
        "func h(w http.ResponseWriter, r *http.Request) {\n"
        '\texec.Command("sh", "-c", r.FormValue("c")).Run()\n}\n'
    )
    _write(tmp_path, "app.go", source)
    _write(tmp_path, "gen.pb.go", "// Code generated by protoc-gen-go. DO NOT EDIT.\n\n" + source)
    _write(tmp_path, "late.go", source + "\n// Code generated by x. DO NOT EDIT.\n")
    result = opengrep.scan(tmp_path, load_rules())
    cov = result.coverage["go"]
    assert (cov.files_parsed, cov.failed_files, cov.bounds_hit) == (2, ["gen.pb.go"], 0)
    assert sorted(f.sink.file for f in result.findings) == ["app.go", "late.go"]


@needs_opengrep
def test_generated_java_files_are_reported_not_analyzed(tmp_path):
    source = (
        "import javax.servlet.http.HttpServletRequest;\n\n"
        "public class App {\n"
        "    void h(HttpServletRequest r) throws Exception {\n"
        '        Runtime.getRuntime().exec(r.getParameter("c"));\n'
        "    }\n}\n"
    )
    generated = 'import javax.annotation.processing.Generated;\n\n@Generated("mapstruct")\n'
    _write(tmp_path, "pom.xml", "<project/>\n")
    _write(tmp_path, "src/main/java/App.java", source)
    # A package named target or build in the sources is not build output.
    _write(tmp_path, "src/main/java/target/Late.java", source + "@Generated\nclass Inner {}\n")
    _write(tmp_path, "src/main/java/build/App.java", source)
    _write(tmp_path, "src/main/java/Gen.java", generated + source)
    _write(tmp_path, "target/generated-sources/App.java", source)
    _write(tmp_path, "web/build/generated/sources/App.java", source)
    result = opengrep.scan(tmp_path, load_rules())
    cov = result.coverage["java"]
    failed = [
        "src/main/java/Gen.java",
        "target/generated-sources/App.java",
        "web/build/generated/sources/App.java",
    ]
    assert (cov.files_parsed, cov.failed_files, cov.bounds_hit) == (3, failed, 0)
    assert sorted(f.sink.file for f in result.findings) == [
        "src/main/java/App.java",
        "src/main/java/build/App.java",
        "src/main/java/target/Late.java",
    ]


@pytest.mark.parametrize(
    ("source", "generated"),
    [
        # A field-level @Generated in a hand-written entity is not the type's.
        (
            "@Entity public class User {\n    @Generated(GenerationTime.INSERT)\n"
            "    private Long id;\n}\n",
            False,
        ),
        ("@Entity\npublic class User {\n    @Generated\n    private Long id;\n}\n", False),
        ('@Generated("x")\n@Entity public class User {}\n', True),
        ("/** Doc. */\n@Entity @javax.annotation.Generated public final class User {}\n", True),
        ("// @Generated\npublic class User {}\n", False),
        ('@Generated(\n    value = "gen",\n    date = "2024")\nclass User {}\n', True),
    ],
)
def test_only_a_generated_annotation_on_the_top_level_type_counts(tmp_path, source, generated):
    _write(tmp_path, "User.java", "package a;\n\n" + source)
    assert opengrep._generated_java(tmp_path, "User.java") is generated


def test_generated_java_check_is_linear_on_blank_lines(tmp_path):
    _write(tmp_path, "A.java", "\n" * 200_000)  # the old regex took ~25 s here
    start = time.perf_counter()
    assert opengrep._generated_java(tmp_path, "A.java") is False
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("rel", ["A.java", "gen.go", "bundle.js"])
def test_oversized_file_is_too_large_and_never_read(tmp_path, monkeypatch, rel):
    with (tmp_path / rel).open("wb") as f:
        f.truncate(64 * opengrep.MAX_TARGET_BYTES)  # sparse: instant to make, slow to read

    def no_read(self, *args, **kwargs):
        raise AssertionError(f"read {self}")

    monkeypatch.setattr(Path, "read_bytes", no_read)
    monkeypatch.setattr(Path, "open", no_read)
    start = time.perf_counter()
    assert opengrep.excluded(tmp_path, [rel]) == {rel: True}
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize(
    ("rel", "unit"),
    [
        # Lines a quadratic scan or a backtracking regex would revisit.
        ("a.go", "// Code generated "),
        ("b.go", "// Code generated  DO NOT EDIT.x"),
        ("c.go", "// Code generated x\n"),
        ("d.go", "\n"),
        ("a.js", "\n"),
        ("a.java", "/*\n"),
        ("b.java", "@Generated "),
        ("c.java", "@Generated\n"),
    ],
)
def test_exclusion_checks_are_linear_on_crafted_files(tmp_path, rel, unit):
    _write(tmp_path, rel, unit * (opengrep.MAX_TARGET_BYTES // len(unit)))
    start = time.perf_counter()
    assert opengrep.excluded(tmp_path, [rel]) == {}
    assert time.perf_counter() - start < 1


@needs_opengrep
def test_minified_bundles_are_reported_not_analyzed(tmp_path):
    source = 'const app = require("express")();\napp.get("/", (req, res) => eval(req.query.c));\n'
    _write(tmp_path, "app.js", source)
    _write(tmp_path, "vendor/app.min.js", source)
    _write(tmp_path, "bundle.js", source.replace("\n", "") + "x = 1;" * 400 + "\n")
    result = opengrep.scan(tmp_path, load_rules())
    cov = result.coverage["javascript"]
    assert cov.files_parsed == 1
    assert cov.failed_files == ["bundle.js", "vendor/app.min.js"]
    assert cov.bounds_hit == 0
    assert [f.sink.file for f in result.findings] == ["app.js"]


@needs_opengrep
def test_files_with_bare_carriage_returns_are_analyzed_at_their_real_lines(tmp_path):
    # Python, JavaScript, Java and Kotlin end a line at a bare \r; Opengrep does not,
    # and in taint mode it then reports neither an error nor a result for a Python
    # file (issue #61). Opengrep gets a copy with each bare \r as \n: same bytes, same
    # offsets, and lines counted as the language counts them.
    py = [
        "from flask import request",
        "import os",
        "def f():",
        "    os.system(request.args['c'])",
        "",
    ]
    js = [
        "const { exec } = require('child_process');",
        "const app = require('express')();",
        "app.get('/', (req, res) => {",
        "  exec(req.query.c);",
        "});",
        "",
    ]
    for name, nl in (("cr", "\r"), ("crlf", "\r\n"), ("lf", "\n")):
        (tmp_path / f"{name}.py").write_bytes(nl.join(py).encode())
        (tmp_path / f"{name}.js").write_bytes(nl.join(js).encode())
    result = opengrep.scan(tmp_path, load_rules())
    assert result.coverage["python"].failed_files == []
    assert result.coverage["javascript"].failed_files == []
    got = sorted((f.sink.file, f.sink.line) for f in result.findings)
    assert got == [(f"{n}.{e}", 4) for n in ("cr", "crlf", "lf") for e in ("js", "py")]
    files = opengrep.discover(tmp_path, {"python", "javascript"})[1]
    assert opengrep.excluded(tmp_path, files) == {}
    assert sorted(tmp_path.iterdir()) == sorted(  # nothing written into the repo
        tmp_path / f"{n}.{e}" for n in ("cr", "crlf", "lf") for e in ("js", "py")
    )


def test_every_layer_past_the_in_file_scan_gets_the_same_files(tmp_path):
    _write(tmp_path, "app.js", "f(1);\n")
    _write(tmp_path, "app.min.js", "f(1);\n")
    _write(tmp_path, "bundle.js", "x = 1;" * 400 + "\n")
    _write(tmp_path, "main.go", "package main\n")
    _write(tmp_path, "gen.go", "// Code generated by x. DO NOT EDIT.\n\npackage main\n")
    _write(tmp_path, "app.py", "x = 1\n")
    _write(tmp_path, "big.py", "x = 1\n" * (opengrep.MAX_TARGET_BYTES // 6 + 1))
    files = opengrep.discover(tmp_path, {"python", "javascript", "go"})[1]
    want = {"app.min.js": False, "bundle.js": False, "gen.go": False, "big.py": True}
    assert opengrep.excluded(tmp_path, files) == want
    got = opengrep.sources(tmp_path, {"python", "javascript", "go"})
    assert got == ["app.js", "app.py", "main.go"]


@needs_opengrep
def test_a_file_over_the_size_cap_is_a_bound(tmp_path):
    # Opengrep, given --max-target-bytes too, draws the line in the same place.
    _write(tmp_path, "app.py", "x = 1\n")
    _write(tmp_path, "at.py", "#" * (opengrep.MAX_TARGET_BYTES - 1) + "\n")
    _write(tmp_path, "over.py", "#" * opengrep.MAX_TARGET_BYTES + "\n")
    cov = opengrep.scan(tmp_path, load_rules()).coverage["python"]
    assert (cov.files_parsed, cov.failed_files, cov.bounds_hit) == (2, ["over.py"], 1)


@needs_opengrep
@pytest.mark.parametrize("ignore_file", [None, ".semgrepignore"])
def test_ignore_lists_do_not_drop_or_misreport_files(tmp_path, ignore_file):
    # Opengrep's built-in ignore list (tests/, test/, ...) and a repo's .semgrepignore
    # must not decide what is scanned: discovery does. Opengrep 1.31 lists such files as
    # skipped yet still analyzes them, which used to show up here as false coverage gaps.
    source = "import os\nfrom flask import request\nos.system(request.args.get('x'))\n"
    _write(tmp_path, "tests/test_app.py", source)
    _write(tmp_path, "app.py", source)
    if ignore_file:
        _write(tmp_path, ignore_file, "app.py\n")
    result = opengrep.scan(tmp_path, load_rules())
    cov = result.coverage["python"]
    assert (cov.files_parsed, cov.failed_files) == (2, [])
    assert sorted({f.sink.file for f in result.findings}) == ["app.py", "tests/test_app.py"]


def test_result_without_a_trace_is_a_coverage_gap(monkeypatch, tmp_path):
    rules = load_rules()
    _write(tmp_path, "a.py", "x = 1\n")
    _write(tmp_path, "b.py", "x = 1\n")
    rule_id = sorted(rules.rules())[0]
    out = {
        "results": [{"path": "a.py", "extra": {"metadata": {"rowan_rule": rule_id}}}],
        "errors": [],
        "paths": {"scanned": ["a.py", "b.py"]},
    }
    monkeypatch.setattr(opengrep, "locate_opengrep", lambda: ("opengrep", ""))
    monkeypatch.setattr(opengrep, "_version", lambda binary: "test")
    monkeypatch.setattr(opengrep, "_run", lambda *args: out)
    result = opengrep.scan(tmp_path, rules)
    assert result.findings == []
    cov = result.coverage["python"]
    assert (cov.files_parsed, cov.failed_files, cov.bounds_hit) == (1, ["a.py"], 1)


def test_scan_without_opengrep_raises(monkeypatch):
    monkeypatch.setattr(
        opengrep,
        "locate_opengrep",
        lambda: (None, "no compatible Opengrep 2.x binary found; run `rowan install-engine`"),
    )
    with pytest.raises(opengrep.OpengrepError):
        opengrep.scan(FIXTURES_DIR, load_rules())


def test_class_pairs_only_with_its_source_kinds():
    pairs = load_rules().rules()
    assert "py-unsafe-deserialization.file" in pairs
    assert "py-path-traversal.file" not in pairs


def test_only_regular_files_inside_the_root_are_read(tmp_path):
    _write(tmp_path, "repo/app.py", "x = 1\n")
    _write(tmp_path, "outside.py", "x = 1\n")
    repo = tmp_path / "repo"
    (repo / "zero.py").symlink_to("/dev/zero")  # reading it would never end
    (repo / "linked.py").symlink_to(repo / "app.py")
    (repo / "out").symlink_to(tmp_path, target_is_directory=True)
    os.mkfifo(repo / "pipe.py")  # opening it would block
    assert opengrep.regular_file(repo / "app.py", repo)
    assert opengrep.read_source(repo / "app.py", repo) == b"x = 1\n"
    for rel in ["zero.py", "linked.py", "pipe.py", "out/outside.py", "../outside.py"]:
        assert not opengrep.regular_file(repo / rel, repo), rel
        assert opengrep.read_source(repo / rel, repo) is None, rel
    assert not opengrep.regular_file(repo / "zero.py")
    _write(repo, "big.py", "x = 1\n" * (opengrep.MAX_TARGET_BYTES // 6 + 1))
    assert opengrep.read_source(repo / "big.py", repo) is None


DEEP_SUM = "x = " + " + ".join(["1"] * 120_000) + "\n"  # 480 KB; ast.parse: RecursionError


def test_parse_python_returns_none_past_the_parser_limits():
    assert opengrep.parse_python("x = 1\n") is not None
    assert opengrep.parse_python(DEEP_SUM) is None
    assert opengrep.parse_python("x = " + "-" * 100_000 + "1\n") is None  # MemoryError
    assert opengrep.parse_python("x = " + " + ".join(["1"] * 150) + "\n") is not None
    too_deep = "x = " + " + ".join(["1"] * (opengrep.MAX_AST_DEPTH + 1)) + "\n"
    assert opengrep.parse_python(too_deep) is None


# Python 3.14 (PEP 758) drops the parentheses around several exception types.
PEP_758 = """def f():
    try:
        g()
    except ValueError, KeyError:
        return 1
    except (IndexError, NameError) as e:
        return e
    try:
        g()
    except* OSError, TypeError:
        return 2
"""


def test_parse_python_reads_unparenthesized_except_lists():
    tree = opengrep.parse_python(PEP_758)
    assert tree is not None
    handlers = [n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler)]
    names = [sorted(e.id for e in ast.walk(h.type) if isinstance(e, ast.Name)) for h in handlers]
    assert names == [
        ["KeyError", "ValueError"],
        ["IndexError", "NameError"],
        ["OSError", "TypeError"],
    ]
    # Columns are as written: the first type stays where it is in the source.
    assert handlers[0].type.elts[0].col_offset == PEP_758.splitlines()[3].index("ValueError")
    assert opengrep.parse_python("except A, B:\n") is None  # still a syntax error


def test_deeply_nested_file_is_a_bound_not_a_crash(monkeypatch, tmp_path):
    _write(tmp_path, "a.py", "x = 1\n")
    _write(tmp_path, "deep.py", DEEP_SUM)
    _write(tmp_path, "nested.py", "x = " + " + ".join(["1"] * 300) + "\n")  # parses
    out = {"results": [], "errors": [], "paths": {"scanned": ["a.py", "deep.py", "nested.py"]}}
    monkeypatch.setattr(opengrep, "locate_opengrep", lambda: ("opengrep", ""))
    monkeypatch.setattr(opengrep, "_version", lambda binary: "test")
    monkeypatch.setattr(opengrep, "_run", lambda *args: out)
    cov = opengrep.scan(tmp_path, load_rules()).coverage["python"]
    assert (cov.files_parsed, cov.failed_files, cov.bounds_hit) == (1, ["deep.py", "nested.py"], 2)


def test_discovery_leaves_out_excluded_paths(tmp_path):
    for rel in ["app.py", "tests/test_app.py", "pkg/tests/t.py", "api/x_pb2.py", "src/gen/g.py"]:
        _write(tmp_path, rel, "x = 1\n")
    # A pattern matches the repo-relative path or any directory on it.
    with opengrep.excluding(["tests", "*_pb2.py", "src/gen/*"]):
        assert opengrep.discover(tmp_path, {"python"})[1] == ["app.py", "pkg/tests/t.py"]
        with opengrep.excluding(["*/tests"]):  # nested: the inner patterns only
            assert opengrep.discover(tmp_path, {"python"})[1] == [
                "api/x_pb2.py",
                "app.py",
                "src/gen/g.py",
                "tests/test_app.py",
            ]
    assert len(opengrep.discover(tmp_path, {"python"})[1]) == 5  # and none after
    with opengrep.excluding(["./tests/"]):  # spelled as a shell path
        assert "tests/test_app.py" not in opengrep.discover(tmp_path, {"python"})[1]


def test_opt_in_checks_run_only_when_asked():
    every = load_rules(opt_in=True).checks
    default = load_rules().checks
    assert any(c.opt_in for c in every), "no opt-in check to test"
    assert [c.id for c in default] == [c.id for c in every if not c.opt_in]


def test_a_source_spec_may_name_what_rowan_assumes_about_it():
    rules = load_rules()
    hub = next(s for s in rules.sources if s.id == "py-hf-hub-download")
    assert hub.assumes
    assert all(s.assumes is None or s.assumes.strip() for s in rules.sources)


@needs_opengrep
def test_a_flow_from_an_assumed_source_carries_the_assumption(fixture_scan):
    """A downloaded model's repo id is usually the operator's own choice: rated one level
    down, with the reason, at the source's line."""
    _, result = fixture_scan
    hub = _findings_in(result, "code/file_hub_runpy.py", "py-code-execution")
    assert len(hub) == 2
    for f in hub:
        assumed = [a for a in f.assumptions if a.kind == "source-chooser"]
        assert len(assumed) == 1
        assert (assumed[0].file, assumed[0].line) == (f.flow[0].file, f.flow[0].line)
        assert f.base_severity.value == "critical"
        assert f.severity.value == "high"


@needs_opengrep
def test_a_flow_from_any_other_source_carries_no_such_assumption(fixture_scan):
    _, result = fixture_scan
    others = [f for f in result.findings if f.source_kind and f.source_kind.value != "file"]
    assert others
    assert not any(a.kind == "source-chooser" for f in others for a in f.assumptions)
