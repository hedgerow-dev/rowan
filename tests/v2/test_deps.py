"""Tests for dependency CVE checking (rowan2.deps) over v1's SCA pass.

Offline: osv.dev is replaced by fakes of httpx.post (querybatch) and httpx.get (the
full advisory record). The advisory below is made up for the tests."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from rowan2 import deps, opengrep, resolve_go, resolve_ts, schema
from rowan2 import sca as v1_sca
from rowan2.cli import main
from rowan2.resolve_py import LangserverError, Resolver, find_langserver
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import EvidenceTier, ScanResult, Severity, StepKind, to_canonical_json

ADVISORY = {
    "id": "GHSA-test-yaml-load",
    "summary": "yaml.load runs arbitrary code",
    "details": "Calling `yaml.load` on untrusted input runs code.",
    "aliases": ["CVE-2099-0001"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "database_specific": {"cwe_ids": ["CWE-502"]},
    "affected": [
        {
            "package": {"name": "pyyaml", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}],
        }
    ],
}
# The same vulnerability under a second database's id, with less detail: OSV returns
# both, and only one finding should come of them.
DUPLICATE = {
    "id": "PYSEC-test-1",
    "summary": "duplicate record",
    "aliases": ["CVE-2099-0001"],
    "affected": ADVISORY["affected"],
}
RECORDS = {r["id"]: r for r in (ADVISORY, DUPLICATE)}
# A known-malicious package (OSV's MAL- feed).
MALWARE = {
    "id": "MAL-2099-1",
    "summary": "steals credentials",
    "affected": [{"package": {"name": "evilpkg", "ecosystem": "PyPI"}, "versions": ["1.0.0"]}],
}


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


needs_langserver = pytest.mark.skipif(
    not _have_langserver(), reason="no basedpyright-langserver (set ROWAN2_PYRIGHT)"
)


@pytest.fixture
def osv(monkeypatch):
    """A fake osv.dev. Returns its advisory records by id, for a test to change."""
    records = dict(RECORDS)

    def post(url, json, timeout):
        results = []
        for q in json["queries"]:
            ids = sorted(
                i
                for i, r in records.items()
                if any(a["package"]["name"] == q["package"]["name"] for a in r["affected"])
            )
            results.append({"vulns": [{"id": i, "modified": "2099-01-01T00:00:00Z"} for i in ids]})
        return httpx.Response(200, json={"results": results}, request=httpx.Request("POST", url))

    def get(url, timeout):
        record = records[url.rsplit("/", 1)[1]]
        return httpx.Response(200, json=record, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr(httpx, "get", get)
    monkeypatch.setattr(v1_sca, "OSV_RETRY_DELAY", 0)
    return records


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network used without --sca")

    monkeypatch.setattr(httpx, "post", refuse)
    monkeypatch.setattr(httpx, "get", refuse)


def _repo(tmp_path, code: str):
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\npyyaml==5.3.1\n")
    (tmp_path / "app.py").write_text(code)
    return tmp_path


CALLS_LOAD = "import yaml\n\n\ndef read(path):\n    return yaml.load(open(path))\n"
SAFE_LOAD = "import yaml\n\n\ndef read(path):\n    return yaml.safe_load(open(path))\n"


def _scan(repo):
    resolver = Resolver(repo, None, cache=False)
    try:
        return deps.scan_deps(repo, resolver, network=True)
    finally:
        resolver.close()


@needs_langserver
def test_called_vulnerable_function_is_artifact_verified(tmp_path, osv):
    findings, coverage = _scan(_repo(tmp_path, CALLS_LOAD))
    (f,) = findings
    assert f.rule == "dep-pypi-vulnerable.CVE-2099-0001"
    assert f.cwe == "CWE-502"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    # Called is not exploitable: the base is capped at high, and no input was looked
    # for. The function is named only by the advisory's text.
    assert f.base_severity == Severity.high
    assert [a.kind for a in f.assumptions] == [
        "untrusted-input-not-shown",
        "vulnerable-function-inferred",
    ]
    assert f.severity == Severity.low
    assert "untrusted input not checked" in f.sink.note
    assert [s.kind for s in f.flow] == [StepKind.propagate, StepKind.sink]
    assert (f.flow[0].file, f.flow[0].line) == ("requirements.txt", 2)
    assert (f.sink.file, f.sink.line, f.sink.snippet) == (
        "app.py",
        5,
        "return yaml.load(open(path))",
    )
    assert "GHSA-test-yaml-load (CVE-2099-0001)" in f.sink.note
    assert "yaml.load" in f.sink.note
    assert coverage.files_parsed == 1 and coverage.failed_files == []


@needs_langserver
def test_uncalled_vulnerable_function_is_pattern_only(tmp_path, osv):
    findings, _ = _scan(_repo(tmp_path, SAFE_LOAD))
    (f,) = findings
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.base_severity == Severity.critical
    assert f.severity == Severity.medium
    assert (f.sink.file, f.sink.line) == ("requirements.txt", 2)
    assert "no resolved call reaches yaml.load" in f.sink.note


@needs_langserver
@pytest.mark.parametrize("confidence", ["high", "low"])
def test_a_call_to_a_public_entry_point_counts_with_its_path(
    tmp_path, osv, monkeypatch, confidence
):
    """rowan2.vulndata's callgraph entries: yaml.safe_load reaches yaml.load, so calling
    it is a call to the vulnerable function, and the note says through what."""
    entry = deps.VulnSymbol(
        "CVE-2099-0001", "yaml.safe_load", "callgraph", confidence, ("yaml.load",)
    )
    monkeypatch.setattr(deps, "vulndata_symbols", lambda eco, pkg, ids: [entry])
    osv[ADVISORY["id"]] = {**ADVISORY, "details": "Unsafe loading."}
    (f,) = _scan(_repo(tmp_path, SAFE_LOAD))[0]
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line) == ("app.py", 5)
    assert "calls yaml.safe_load, which calls yaml.load, a vulnerable function of pyyaml" in (
        f.sink.note
    )
    inferred = [a for a in f.assumptions if a.kind == "vulnerable-function-inferred"]
    if confidence == "high":
        assert inferred == []
    else:
        assert "not all type-resolved" in inferred[0].detail


@needs_langserver
def test_a_repo_module_named_like_the_package_is_not_the_package(tmp_path, osv):
    repo = _repo(tmp_path, CALLS_LOAD)
    (repo / "yaml.py").write_text("def load(stream):\n    return stream\n")
    (f,) = _scan(repo)[0]
    assert f.evidence_tier == EvidenceTier.pattern_only


@needs_langserver
def test_a_package_level_match_alone_is_pattern_only(tmp_path, osv):
    # The advisory names no function, so only v1's per-package map knows yaml.load:
    # the package's API is in use, but that proves nothing about this CVE.
    osv[ADVISORY["id"]] = {**ADVISORY, "details": "Unsafe loading runs code."}
    (f,) = _scan(_repo(tmp_path, CALLS_LOAD))[0]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.severity == Severity.medium
    assert (f.sink.file, f.sink.line) == ("requirements.txt", 2)
    assert "package API in use" in f.sink.note
    assert "CVE-specific function unknown" in f.sink.note


@needs_langserver
def test_osv_symbols_are_per_cve_function_data(tmp_path, osv):
    affected = [
        {
            **ADVISORY["affected"][0],
            "ecosystem_specific": {"imports": [{"path": "yaml", "symbols": ["load"]}]},
        }
    ]
    osv[ADVISORY["id"]] = {**ADVISORY, "details": "Unsafe loading.", "affected": affected}
    (f,) = _scan(_repo(tmp_path, CALLS_LOAD))[0]
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line) == ("app.py", 5)
    assert [a.kind for a in f.assumptions] == ["untrusted-input-not-shown"]
    assert f.severity == Severity.medium


@needs_langserver
def test_osv_symbols_in_the_pypa_imports_shape(tmp_path, osv):
    """PyPA advisories list imports as {modules, attribute}, not {path, symbols}."""
    affected = [
        {
            **ADVISORY["affected"][0],
            "ecosystem_specific": {"imports": [{"modules": ["yaml"], "attribute": "load"}]},
        }
    ]
    osv[ADVISORY["id"]] = {**ADVISORY, "details": "Unsafe loading.", "affected": affected}
    (f,) = _scan(_repo(tmp_path, CALLS_LOAD))[0]
    assert f.evidence_tier == EvidenceTier.artifact_verified


def test_known_malicious_package_is_artifact_verified_critical(tmp_path, osv):
    osv[MALWARE["id"]] = MALWARE
    repo = _repo(tmp_path, SAFE_LOAD)
    (repo / "requirements.txt").write_text("pyyaml==5.3.1\nevilpkg==1.0.0\n")
    findings, _ = deps.scan_deps(repo, None, network=True)
    (f,) = [f for f in findings if "MAL-2099-1" in f.sink.note]
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert f.severity == Severity.critical
    assert [(s.file, s.line, s.kind) for s in f.flow] == [("requirements.txt", 2, StepKind.sink)]


@needs_langserver
@pytest.mark.parametrize(
    ("code", "details", "reachability"),
    [
        (CALLS_LOAD, ADVISORY["details"], "called"),
        (SAFE_LOAD, ADVISORY["details"], "no_resolved_call"),
        (CALLS_LOAD, "Unsafe loading runs code.", "function_unknown"),
    ],
)
def test_sarif_reachability_is_the_reason_deps_gave(tmp_path, osv, code, details, reachability):
    osv[ADVISORY["id"]] = {**ADVISORY, "details": details}
    (f,) = _scan(_repo(tmp_path, code))[0]
    assert schema._reachability(f) == reachability
    result = ScanResult(engine_version="t", rules_version="t", input_hash="0" * 64, findings=[f])
    (res,) = schema.to_sarif(result)["runs"][0]["results"]
    assert res["properties"]["reachability"] == reachability


def test_sarif_reachability_without_resolved_calls(tmp_path, osv):
    """No resolver: not checked, whatever the data knows. A malicious pin says so."""
    osv[MALWARE["id"]] = MALWARE
    repo = _repo(tmp_path, CALLS_LOAD)
    (repo / "requirements.txt").write_text("pyyaml==5.3.1\nevilpkg==1.0.0\n")
    findings, _ = deps.scan_deps(repo, None, network=True)
    got = {f.sink.note.split(":")[0].split(" ")[0]: schema._reachability(f) for f in findings}
    assert got == {"GHSA-test-yaml-load": "not_checked", "MAL-2099-1": "malicious"}


def _locked_yaml_repo(tmp_path, code: str, users: list[str]):
    """An app locked with uv: its own package (editable) needs pyyaml 5.3.1, and so do
    the installed `users`."""
    (tmp_path / "pyproject.toml").write_text(_pyproject("pyyaml==5.3.1", *users))
    needs = "".join(f'{{ name = "{n}" }}, ' for n in ["pyyaml", *users])
    lock = (
        'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n'
        f'source = {{ editable = "." }}\ndependencies = [{needs}]\n'
        '\n[[package]]\nname = "pyyaml"\nversion = "5.3.1"\n'
    )
    for n in users:
        lock += f'\n[[package]]\nname = "{n}"\nversion = "1.0"\ndependencies = [{{ name = "pyyaml" }}]\n'
    (tmp_path / "uv.lock").write_text(lock)
    (tmp_path / "app.py").write_text(code)
    return tmp_path


@needs_langserver
@pytest.mark.parametrize(
    ("users", "reachability"),
    [([], "no_resolved_call"), (["yamlwrapper"], "dependency_may_call")],
)
def test_no_call_from_the_repo_is_not_no_call_when_a_dependency_needs_the_package(
    tmp_path, osv, users, reachability
):
    """Negative control: the repo never calls yaml.load. With nothing but the repo's own
    package needing pyyaml that is no resolved call; when another installed package
    needs it, that package may call yaml.load where Rowan does not look."""
    (f,) = [
        f
        for f in _scan(_locked_yaml_repo(tmp_path, SAFE_LOAD, users))[0]
        if f.sink.file == "uv.lock" and "-vulnerable." in f.rule
    ]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert schema._reachability(f) == reachability
    if users:
        assert "but yamlwrapper depends on pyyaml and may call it" in f.sink.note


def test_input_hash_covers_the_manifests(tmp_path):
    repo = _repo(tmp_path, SAFE_LOAD)
    base = hashlib.sha256(b"sources").hexdigest()
    first = deps.input_hash(base, repo)
    assert first != base
    assert deps.input_hash(base, repo) == first
    (repo / "requirements.txt").write_text("pyyaml==6.0\n")
    assert deps.input_hash(base, repo) != first
    (repo / "requirements.txt").unlink()
    assert deps.input_hash(base, repo) == base


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_with_sca_hashes_the_manifests(tmp_path, osv):
    repo = _repo(tmp_path, SAFE_LOAD)
    without = scan(repo, load_rules()).input_hash
    with_sca = scan(repo, load_rules(), sca=True).input_hash
    assert with_sca != without
    (repo / "requirements.txt").write_text("pyyaml==6.0\n")
    assert scan(repo, load_rules()).input_hash == without
    assert scan(repo, load_rules(), sca=True).input_hash != with_sca


def test_without_a_resolver_the_finding_is_pattern_only(tmp_path, osv):
    findings, _ = deps.scan_deps(_repo(tmp_path, CALLS_LOAD), None, network=True)
    (f,) = findings
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert "calls were not resolved" in f.sink.note


def test_without_sca_nothing_touches_the_network(tmp_path, no_network):
    findings, coverage = deps.scan_deps(_repo(tmp_path, CALLS_LOAD), None, network=False)
    assert findings == []
    assert coverage.files_parsed == 0
    assert coverage.files_failed == 0
    assert coverage.failed_files == []
    assert coverage.skipped_reason == "offline_network_disabled"


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_cli_without_sca_says_dependencies_were_not_checked(tmp_path, no_network):
    result = CliRunner().invoke(main, ["scan", str(_repo(tmp_path, SAFE_LOAD))])
    assert result.exit_code == 0, result.output
    assert "dependencies: skipped (offline_network_disabled)" in result.output
    assert "--sca checks them on osv.dev" in result.output


def test_sca_help_names_osv():
    result = CliRunner().invoke(main, ["scan", "--help"])
    assert "--sca" in result.output and "osv.dev" in result.output


def test_osv_outage_is_a_coverage_gap(tmp_path, monkeypatch):
    def down(*args, **kwargs):
        raise httpx.ConnectError("osv.dev unreachable")

    monkeypatch.setattr(httpx, "post", down)
    monkeypatch.setattr(httpx, "get", down)
    monkeypatch.setattr(v1_sca, "OSV_RETRY_DELAY", 0)
    findings, coverage = deps.scan_deps(_repo(tmp_path, CALLS_LOAD), None, network=True)
    assert findings == []
    assert coverage.files_failed == 1
    assert coverage.failed_files == ["requirements.txt"]


def test_malformed_osv_answer_is_a_coverage_gap(tmp_path, monkeypatch):
    def garbage(url, json, timeout):
        body = {"results": [{"vulns": ["not an object"]} for _ in json["queries"]]}
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx, "post", garbage)
    findings, coverage = deps.scan_deps(_repo(tmp_path, CALLS_LOAD), None, network=True)
    assert findings == []
    assert coverage.failed_files == ["requirements.txt"]


def test_output_is_deterministic(tmp_path, osv):
    repo = _repo(tmp_path, CALLS_LOAD)
    (repo / "sub").mkdir()
    (repo / "sub" / "requirements.txt").write_text("pyyaml>=5.0\n")

    def canonical():
        findings, coverage = deps.scan_deps(repo, None, network=True)
        result = ScanResult(
            engine_version="test",
            rules_version="test",
            input_hash=hashlib.sha256(b"").hexdigest(),
            coverage={"dependencies": coverage},
            findings=findings,
        )
        return to_canonical_json(result)

    first = canonical()
    assert first == canonical()
    assert '"sub/requirements.txt"' in first
    # The range pin is an assumption, so it costs a severity level.
    assert '"version-unpinned"' in first


@pytest.mark.parametrize(
    ("callee", "entry", "package", "expected"),
    [
        ("yaml.load", "yaml.load", "pyyaml", True),
        ("requests.api.get", "requests.get", "requests", True),
        ("yaml.loader.Loader.load", "yaml.load", "pyyaml", False),
        ("builtins.dict.get", "requests.get", "requests", False),
        ("torch.serialization.load", "load", "torch", True),
        ("numpy.load", "load", "torch", False),
        ("jinja2.environment.Template.__init__", "Template", "jinja2", True),
        ("fakevuln.core.Parser.feed", "fakevuln.Parser", "fakevuln", True),
        ("fakevuln.core.Parser.__init__", "fakevuln.Parser.__init__", "fakevuln", True),
        ("requests.api.get", "requests.api", "requests", False),
    ],
)
def test_callee_matching(callee, entry, package, expected):
    assert deps._matches(callee, entry, package) is expected


@pytest.mark.parametrize(
    ("callee", "entry", "expected"),
    [
        ("yaml.loader.Loader.__init__", "yaml.Loader", False),
        ("yaml.loader.Loader.__init__", "yaml.Loader.__init__", True),
        ("fakevuln.core.Parser.feed", "fakevuln.Parser", False),
        ("fakevuln.core.Parser.feed", "fakevuln.Parser.feed", True),
    ],
)
def test_a_class_named_in_prose_matches_only_what_it_names(callee, entry, expected):
    assert deps._matches(callee, entry, "", classes=False) is expected


def _structured(osv, symbols: list[str], path: str = "yaml"):
    """The advisory names its functions in OSV's structured data only."""
    affected = [
        {
            **ADVISORY["affected"][0],
            "ecosystem_specific": {"imports": [{"path": path, "symbols": symbols}]},
        }
    ]
    osv[ADVISORY["id"]] = {**ADVISORY, "details": "Unsafe loading.", "affected": affected}


# Review fixes (spikes/review-3).


@pytest.mark.parametrize("lock", ["[]", "[" * 100_000 + "]" * 100_000], ids=["empty", "deep"])
def test_a_hostile_lockfile_is_not_read_without_sca(tmp_path, no_network, lock):
    (tmp_path / "package.json").write_text('{"dependencies": {"a": "1.0.0"}}')
    (tmp_path / "package-lock.json").write_text(lock)
    findings, coverage = deps.scan_deps(tmp_path, None, network=False)
    assert findings == []
    assert coverage.files_parsed == 0
    assert coverage.files_failed == 0
    assert coverage.failed_files == []
    assert coverage.skipped_reason == "offline_network_disabled"


def test_config_only_toml_and_flag_only_requirements_are_not_failed(tmp_path, no_network):
    (tmp_path / "pyproject.toml").write_text("[tool.ruff]\nline-length = 100\n")
    (tmp_path / "requirements.txt").write_text(
        "# base\n--index-url https://pypi.org/simple\n--no-index\n"
    )
    findings, coverage = deps.scan_deps(tmp_path, None, network=True)
    assert findings == []
    assert coverage.files_parsed == 2
    assert coverage.files_failed == 0
    assert coverage.failed_files == []
    assert coverage.skipped_reason is None


def test_include_and_editable_only_requirements_still_fail(tmp_path, no_network):
    (tmp_path / "requirements.txt").write_text("# base\n-r base.txt\n-c constr.txt\n-e .\n")
    findings, coverage = deps.scan_deps(tmp_path, None, network=True)
    assert findings == []
    assert coverage.files_parsed == 0
    assert coverage.files_failed == 1
    assert coverage.failed_files == ["requirements.txt"]


def test_malformed_pyproject_toml_still_fails(tmp_path, no_network):
    (tmp_path / "pyproject.toml").write_text('[project\nname = "broken"')
    findings, coverage = deps.scan_deps(tmp_path, None, network=True)
    assert findings == []
    assert coverage.files_parsed == 0
    assert coverage.files_failed == 1
    assert coverage.failed_files == ["pyproject.toml"]


@pytest.mark.parametrize("lock", ["[]", "[" * 100_000 + "]" * 100_000], ids=["empty", "deep"])
def test_a_hostile_lockfile_is_a_gap_with_sca(tmp_path, osv, lock):
    (tmp_path / "package.json").write_text('{"dependencies": {"a": "1.0.0"}}')
    (tmp_path / "package-lock.json").write_text(lock)
    findings, coverage = deps.scan_deps(tmp_path, None, network=True)
    assert findings == []
    assert "package-lock.json" in coverage.failed_files
    assert "package.json" not in coverage.failed_files  # checked on its own


@needs_langserver
def test_an_unpinned_version_is_never_artifact_verified(tmp_path, osv):
    _structured(osv, ["load"])
    repo = _repo(tmp_path, CALLS_LOAD)
    (repo / "requirements.txt").write_text("pyyaml>=5.0\n")
    (f,) = _scan(repo)[0]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert [a.kind for a in f.assumptions] == ["version-unpinned"]
    assert (f.sink.file, f.sink.line) == ("app.py", 5)
    assert "not pinned" in f.sink.note


LOADER = "import yaml\n\n\ndef read(path):\n    return yaml.Loader(open(path))\n"


@needs_langserver
def test_a_class_named_in_advisory_text_does_not_match_its_constructor(tmp_path, osv):
    osv[ADVISORY["id"]] = {**ADVISORY, "details": "The `yaml.Loader` class is unsafe."}
    (f,) = _scan(_repo(tmp_path, LOADER))[0]
    assert f.evidence_tier == EvidenceTier.pattern_only


@needs_langserver
def test_a_class_named_in_structured_data_matches_its_constructor(tmp_path, osv):
    _structured(osv, ["Loader"])
    (f,) = _scan(_repo(tmp_path, LOADER))[0]
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line) == ("app.py", 5)


def test_a_malicious_advisory_that_leaves_out_the_pinned_version_is_no_finding(tmp_path, osv):
    osv[MALWARE["id"]] = MALWARE  # lists 1.0.0 only
    repo = _repo(tmp_path, SAFE_LOAD)
    (repo / "requirements.txt").write_text("evilpkg==2.0.0\n")
    assert deps.scan_deps(repo, None, network=True)[0] == []


def test_a_malicious_package_with_an_unpinned_version_is_pattern_only(tmp_path, osv):
    osv[MALWARE["id"]] = MALWARE
    repo = _repo(tmp_path, SAFE_LOAD)
    (repo / "requirements.txt").write_text("evilpkg>=0.1\n")
    (f,) = deps.scan_deps(repo, None, network=True)[0]
    assert f.evidence_tier == EvidenceTier.pattern_only


def test_the_advisory_is_in_the_finding_id(tmp_path, osv):
    # A second vulnerability on the same pin: before, the two shared one id and told
    # apart only by a -1 suffix that moves as OSV's data changes.
    osv["GHSA-test-other"] = {
        **ADVISORY,
        "id": "GHSA-test-other",
        "aliases": "CVE-2099-0002",  # not a list: ignored, not iterated by character
    }
    findings, _ = deps.scan_deps(_repo(tmp_path, SAFE_LOAD), None, network=True)
    result = ScanResult(
        engine_version="t", rules_version="t", input_hash="0" * 64, findings=findings
    )
    assert sorted(f.rule for f in result.findings) == [
        "dep-pypi-vulnerable.CVE-2099-0001",
        "dep-pypi-vulnerable.GHSA-test-other",
    ]
    assert all("-" not in f.id for f in result.findings)


@needs_langserver
def test_only_calls_in_files_importing_the_package_are_resolved(tmp_path, osv):
    repo = _repo(tmp_path, CALLS_LOAD)
    (repo / "other.py").write_text(
        "import json\n\n\ndef f(s, d):\n    d.load()\n    return json.load(s)\n"
    )
    resolver = Resolver(repo, None, cache=False)
    try:
        deps.scan_deps(repo, resolver, network=True)
        assert {e.file for e in resolver.edges()} == {"app.py"}
    finally:
        resolver.close()


def test_input_hash_does_not_read_past_the_size_cap(tmp_path, monkeypatch):
    # A sparse file of any size costs no disk; v1 skips one over the cap unread.
    monkeypatch.setattr(v1_sca.SCAPass, "MAX_DEP_FILE_BYTES", 10)
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("pyyaml==5.3.1\n")
    first = deps.input_hash("base", tmp_path)
    manifest.write_text("pyyaml==6.0.0\n")
    assert deps.input_hash("base", tmp_path) == first
    manifest.write_text("a==1\n")
    assert deps.input_hash("base", tmp_path) != first


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs file modes")
def test_an_unreadable_directory_is_skipped(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3.1\n")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        assert deps.discover(tmp_path) == (tmp_path.resolve(), ["requirements.txt"])
    finally:
        locked.chmod(0o755)


# Manifest vs lockfile drift: a direct dependency the lockfile does not list, or pins
# outside the manifest's range. Local file comparison only.


def _uv_lock(*packages: tuple[str, str]) -> str:
    return "version = 1\n" + "".join(
        f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n' for name, version in packages
    )


def _pyproject(*deps_: str) -> str:
    listed = "".join(f'    "{d}",\n' for d in deps_)
    return f'[project]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n{listed}]\n'


def _drift(tmp_path, manifest: str, lock: str, lock_name: str = "uv.lock"):
    name = (
        "package.json" if lock_name in ("package-lock.json", "pnpm-lock.yaml") else "pyproject.toml"
    )
    (tmp_path / name).write_text(manifest)
    if lock:
        (tmp_path / lock_name).write_text(lock)
    findings, _ = deps.scan_deps(tmp_path, None, network=True)
    return [f for f in findings if "-vulnerable." not in f.rule]


def test_a_dependency_missing_from_the_lockfile_is_found(tmp_path, osv):
    lock = _uv_lock(("app", "0.1.0"), ("click", "8.1.7"))
    (f,) = _drift(tmp_path, _pyproject("click>=8.0", "filelock>=3.16,<4.0"), lock)
    assert f.rule == "dep-pypi-unlocked.filelock"
    assert (f.cwe, f.evidence_tier) == ("CWE-829", EvidenceTier.pattern_only)
    assert (f.base_severity, f.severity) == (Severity.low, Severity.low)
    assert (f.sink.file, f.sink.line, f.sink.snippet) == (
        "pyproject.toml",
        6,
        '"filelock>=3.16,<4.0",',
    )
    assert "uv.lock does not list it" in f.sink.note


def test_a_dependency_in_the_lockfile_is_no_finding(tmp_path, osv):
    lock = _uv_lock(("app", "0.1.0"), ("click", "8.1.7"))
    assert _drift(tmp_path, _pyproject("click>=8.0"), lock) == []


def test_lockfile_names_are_compared_normalised(tmp_path, osv):
    lock = _uv_lock(("foo-bar", "1.2.0"))
    assert _drift(tmp_path, _pyproject("Foo_Bar>=1.0"), lock) == []


def test_without_a_lockfile_there_is_no_drift(tmp_path, osv):
    assert _drift(tmp_path, _pyproject("filelock>=3.16"), "") == []


@pytest.mark.skipif(sys.platform == "win32", reason="needs symlinks")
def test_a_symlinked_lockfile_is_not_read(tmp_path, osv):
    outside = tmp_path / "outside.lock"
    outside.write_text(_uv_lock(("click", "8.1.7")))
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "uv.lock").symlink_to(outside)
    # Read through the link, the lock would show filelock missing.
    assert _drift(repo, _pyproject("filelock>=3.16"), "") == []


def test_a_dependency_with_a_marker_is_not_reported_missing(tmp_path, osv):
    # uv leaves out a dependency whose marker requires-python rules out.
    lock = _uv_lock(("app", "0.1.0"))
    assert _drift(tmp_path, _pyproject("tomli>=2.0; python_version < '3.11'"), lock) == []


def test_a_lockfile_pin_outside_the_declared_range_is_found(tmp_path, osv):
    lock = _uv_lock(("click", "7.1.2"), ("rich", "13.7.0"))
    (f,) = _drift(tmp_path, _pyproject("click>=8.0,<9", "rich>=13"), lock)
    assert f.rule == "dep-pypi-lock-mismatch.click"
    assert (f.cwe, f.severity) == ("CWE-829", Severity.low)
    assert "uv.lock pins click 7.1.2, outside >=8.0,<9" in f.sink.note


def test_an_npm_dependency_missing_from_package_lock_is_found(tmp_path, osv):
    manifest = '{"dependencies": {"left-pad": "^1.3.0", "lodash": "^4.17.0"}}'
    lock = (
        '{"lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "^4.17.0"}},'
        ' "node_modules/lodash": {"version": "4.17.21"}}}'
    )
    (f,) = _drift(tmp_path, manifest, lock, "package-lock.json")
    assert f.rule == "dep-npm-unlocked.left-pad"
    assert "package-lock.json does not list it" in f.sink.note


def test_an_npm_workspace_link_is_not_reported_missing(tmp_path, osv):
    manifest = '{"dependencies": {"lodash": "^4.17.0", "ui": "workspace:*"}}'
    lock = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {}\n"
    assert _drift(tmp_path, manifest, lock, "pnpm-lock.yaml") == []


def test_a_pre_release_compatible_range_takes_the_release_prefix(tmp_path, osv):
    # ~=1.4.2rc1 is >=1.4.2rc1, ==1.4.*
    lock = _uv_lock(("pkg", "1.4.3"))
    assert _drift(tmp_path, _pyproject("pkg~=1.4.2rc1"), lock) == []
    lock = _uv_lock(("pkg", "1.5.0"))
    (f,) = _drift(tmp_path, _pyproject("pkg~=1.4.2rc1"), lock)
    assert f.rule == "dep-pypi-lock-mismatch.pkg"


def test_a_caret_on_a_bare_zero_major_allows_any_zero_minor(tmp_path, osv):
    # ^0 is >=0.0.0, <1.0.0 in Poetry and npm
    manifest = '[tool.poetry.dependencies]\npkg = "^0"\n'
    assert _drift(tmp_path, manifest, _uv_lock(("pkg", "0.5.0")), "poetry.lock") == []


def test_url_path_git_dependencies_are_skipped_while_poetry_optional_is_checked(tmp_path, osv):
    manifest = (
        '[project]\nname = "app"\nversion = "0.1.0"\n'
        'dependencies = ["direct @ https://example.test/direct-1.0.tar.gz"]\n\n'
        "[tool.poetry.dependencies]\n"
        'python = "^3.10"\n'
        'extra_local = { path = "../extra", optional = true }\n'
        'local = { path = "../local" }\n'
        'fork = { git = "https://example.test/fork.git", rev = "main" }\n'
        'wheel = { url = "https://example.test/wheel-1.0.whl" }\n'
        'click = { version = "^8.0" }\n'
    )
    lock = _uv_lock(("click", "7.1.2"))
    found = _drift(tmp_path, manifest, lock, "poetry.lock")
    assert [f.rule for f in found] == ["dep-pypi-lock-mismatch.click"]


def test_poetry_optional_dependency_drift_against_poetry_lock(tmp_path, osv):
    """Issue #23: Poetry locks optional registry deps, so drift in poetry.lock
    is reported, while uv.lock skips Poetry optional entries."""
    manifest = (
        "[tool.poetry.dependencies]\n"
        'python = "^3.10"\n'
        'extra = { version = "^1.0", optional = true }\n'
    )
    for sub in ("missing", "stale", "ok", "uv"):
        (tmp_path / sub).mkdir()
    (missing,) = _drift(tmp_path / "missing", manifest, _uv_lock(("other", "1.0.0")), "poetry.lock")
    assert missing.rule == "dep-pypi-unlocked.extra"

    (stale,) = _drift(tmp_path / "stale", manifest, _uv_lock(("extra", "2.0.0")), "poetry.lock")
    assert stale.rule == "dep-pypi-lock-mismatch.extra"

    assert _drift(tmp_path / "ok", manifest, _uv_lock(("extra", "1.2.3")), "poetry.lock") == []
    assert _drift(tmp_path / "uv", manifest, _uv_lock(("other", "1.0.0")), "uv.lock") == []

    # Dual lockfiles: PEP 621 required dep, mixed list-of-tables, and non-bool
    # optional="false" remain checked against uv.lock as well as poetry.lock.
    dual = tmp_path / "dual"
    dual.mkdir()
    dual_manifest = (
        '[project]\nname = "app"\nversion = "0.1.0"\n'
        'dependencies = ["req>=1.0"]\n\n'
        "[tool.poetry.dependencies]\n"
        'python = "^3.10"\n'
        'req = { version = "^1.0", optional = true }\n'
        'mixed = [{ version = "^1.0", optional = true }, { version = "^2.0" }]\n'
        'strbool = { version = "^1.0", optional = "false" }\n'
        'opt = { version = "^1.0", optional = true }\n'
    )
    (dual / "pyproject.toml").write_text(dual_manifest)
    (dual / "poetry.lock").write_text(
        _uv_lock(("req", "1.1.0"), ("mixed", "1.1.0"), ("strbool", "1.1.0"), ("opt", "1.1.0"))
    )
    (dual / "uv.lock").write_text(_uv_lock(("other", "1.0.0")))
    from rowan2.deps import _lock_drift
    from rowan2.sca import SCAPass

    dual_found = _lock_drift(
        SCAPass(scan_root=dual), dual, ["pyproject.toml", "poetry.lock", "uv.lock"]
    )
    assert sorted(f.rule for f in dual_found) == [
        "dep-pypi-unlocked.mixed",
        "dep-pypi-unlocked.req",
        "dep-pypi-unlocked.strbool",
    ]


def test_a_drift_finding_id_does_not_depend_on_its_line(tmp_path, osv):
    lock = _uv_lock(("click", "8.1.7"))
    (first,) = _drift(tmp_path, _pyproject("click>=8.0", "filelock>=3.16"), lock)
    (moved,) = _drift(tmp_path, "\n\n" + _pyproject("filelock>=3.16", "click>=8.0"), lock)
    assert moved.sink.line != first.sink.line
    assert moved.id == first.id


# Exploitable path: attacker input reaching a vulnerable library function. The
# library is a fake installed into a venv of its own, outside the repo, so the
# resolver sees it as a library, as it would a real dependency.

FAKE_LIB = """\
def parse(text):
    return text


def render(template):
    return template


def compile(source):
    return source


def other(value):
    return value


def evaluate(expr):
    return expr
"""

VIEWS = """\
from flask import Flask, request
from sqlalchemy.orm import Session

import localparse
from helpers import handle
from models import Rule

app = Flask(__name__)


@app.route("/parse")
def parse_view():
    return handle(request.args.get("q"))


@app.route("/local")
def local_view():
    # the vulnerable function's name, but the repo's own function
    return localparse.parse(request.args.get("z"))


@app.post("/rules")
def add_rule(session: Session):
    session.add(Rule(expr=request.json["expr"]))
    session.commit()
"""

LOCALPARSE = "def parse(text):\n    return text\n"

MODELS = """\
from sqlalchemy import String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Rule(Base):
    __tablename__ = "rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    expr: Mapped[str] = mapped_column(String(255))
"""

WORKER = """\
from sqlalchemy import select
from sqlalchemy.orm import Session

import fakevuln
from models import Rule


def run_rules(session: Session):
    for rule in session.scalars(select(Rule)):
        fakevuln.evaluate(rule.expr)
"""

HELPERS = """\
import fakevuln


def handle(text):
    return fakevuln.parse(text)


def banner():
    return fakevuln.render("fixed")


def misc(value):
    return fakevuln.other(value)
"""


def _fake_advisory(osv_id: str, cve: str, symbol: str, cvss: str) -> dict:
    return {
        "id": osv_id,
        "summary": f"{symbol} is unsafe",
        "details": "Unsafe handling.",
        "aliases": [cve],
        "severity": [{"type": "CVSS_V3", "score": cvss}],
        "database_specific": {"cwe_ids": ["CWE-94"]},
        "affected": [
            {
                "package": {"name": "fakevuln", "ecosystem": "PyPI"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}
                ],
                "ecosystem_specific": {"imports": [{"path": "fakevuln", "symbols": [symbol]}]},
            }
        ],
    }


CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.fixture(scope="module")
def fake_app(tmp_path_factory):
    """A repo calling fakevuln three ways, and a venv with fakevuln installed."""
    base = tmp_path_factory.mktemp("exploitable")
    env = base / "env"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(env)], check=True)
    (site,) = (env / "lib").glob("python*/site-packages")
    (site / "fakevuln").mkdir()
    (site / "fakevuln" / "__init__.py").write_text(FAKE_LIB)
    repo = base / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask==3.0.0\nfakevuln==1.0.0\n")
    (repo / "views.py").write_text(VIEWS)
    (repo / "helpers.py").write_text(HELPERS)
    (repo / "localparse.py").write_text(LOCALPARSE)
    (repo / "models.py").write_text(MODELS)
    (repo / "worker.py").write_text(WORKER)
    return repo, env / "bin" / "python"


@pytest.fixture
def fake_osv(osv):
    osv.clear()
    for advisory in (
        _fake_advisory("GHSA-fake-parse", "CVE-2099-1001", "parse", CRITICAL),
        _fake_advisory("GHSA-fake-render", "CVE-2099-1002", "render", CRITICAL),
        _fake_advisory("GHSA-fake-compile", "CVE-2099-1003", "compile", CRITICAL),
        _fake_advisory("GHSA-fake-evaluate", "CVE-2099-1004", "evaluate", CRITICAL),
    ):
        osv[advisory["id"]] = advisory
    return osv


def _dep_scan(fake_app):
    repo, python = fake_app
    result = scan(repo, load_rules(), python=python, cache=False, sca=True)
    by_cve = {}
    for f in result.findings:
        if f.rule.startswith("dep-"):
            by_cve[f.rule.split(".")[1]] = f
    return result, by_cve


needs_engines = pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_langserver(),
    reason="needs Opengrep and basedpyright-langserver",
)


@needs_engines
def test_request_input_reaching_a_vulnerable_function_is_taint_flow(fake_app, fake_osv):
    _, by_cve = _dep_scan(fake_app)

    # (a) request input reaches fakevuln.parse, across files
    f = by_cve["CVE-2099-1001"]
    assert f.rule == "dep-taint.CVE-2099-1001.http_input"
    assert f.evidence_tier == EvidenceTier.taint_flow
    assert f.cwe == "CWE-94"
    assert schema._reachability(f) == "traced"
    assert (f.flow[0].file, f.flow[0].kind) == ("views.py", StepKind.source)
    assert (f.sink.file, f.sink.line) == ("helpers.py", 5)
    assert "fakevuln.parse" in f.sink.note
    # localparse.parse(request...) is written like the call but is not it
    assert "more flows" not in f.sink.note
    assert [a.kind for a in f.assumptions] == ["vulnerable-argument-unknown"]
    assert (f.base_severity, f.severity) == (Severity.critical, Severity.high)

    # (b) only a constant reaches fakevuln.render: called, not shown exploitable
    f = by_cve["CVE-2099-1002"]
    assert f.rule == "dep-pypi-vulnerable.CVE-2099-1002"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line) == ("helpers.py", 9)
    assert "called, no untrusted input found" in f.sink.note
    assert [a.kind for a in f.assumptions] == ["untrusted-input-not-shown"]
    assert (f.base_severity, f.severity) == (Severity.high, Severity.medium)

    # (c) the package is in use, but not its vulnerable fakevuln.compile
    f = by_cve["CVE-2099-1003"]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.sink.file == "requirements.txt"
    assert "no resolved call reaches fakevuln.compile" in f.sink.note
    assert f.severity == Severity.medium

    # request input stored in a model column, read back into fakevuln.evaluate
    f = by_cve["CVE-2099-1004"]
    assert f.rule == "dep-taint.CVE-2099-1004.store"
    assert (f.flow[0].file, f.sink.file, f.sink.line) == ("views.py", "worker.py", 10)


@needs_engines
def test_exploitable_path_output_is_deterministic(fake_app, fake_osv):
    first, _ = _dep_scan(fake_app)
    second, _ = _dep_scan(fake_app)
    assert to_canonical_json(first) == to_canonical_json(second)


def test_a_snippet_is_never_read_through_a_symlinked_directory(tmp_path):
    # A path that passes through a directory symlink out of the repo is not read,
    # even when its last component is a regular file.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("TOKEN = 'do-not-leak'\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pkg").symlink_to(outside, target_is_directory=True)
    assert deps._line(repo, repo / "pkg" / "secret.py", 1) == ""
    assert deps._declared_at(repo, repo / "pkg" / "secret.py", "TOKEN") == (1, "")
    assert deps._words(repo, repo / "pkg" / "secret.py") == {}


@needs_langserver
@pytest.mark.parametrize(
    ("published", "said"), [("2099-01-01T00:00:00Z", True), ("2001-01-01T00:00:00Z", False)]
)
def test_an_advisory_newer_than_the_pack_says_so(tmp_path, osv, published, said):
    # A function unknown because the advisory came out after the vulnerable-function
    # data was built is a different gap from one no source names: the note says which.
    osv[ADVISORY["id"]] = {
        **ADVISORY,
        "details": "Unsafe loading runs code.",
        "published": published,
    }
    (f,) = _scan(_repo(tmp_path, CALLS_LOAD))[0]
    assert "CVE-specific function unknown" in f.sink.note
    assert ("newer than Rowan's vulnerable-function data" in f.sink.note) is said


def _unmodelled_repo(root):
    """pyramid is the one third-party package no spec models: fastapi and aiohttp are,
    os is the standard library, typing_extensions is allow-listed, and app.helpers and
    the relative import are the repo's own."""
    (root / "app").mkdir()
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "helpers.py").write_text("import os\nimport pyramid\n")
    (root / "app" / "main.py").write_text(
        "import aiohttp\nfrom fastapi import FastAPI\nfrom pyramid.config import Configurator\n"
        "from typing_extensions import Self\nfrom app import helpers\nfrom . import helpers\n"
        "import tool\n"
    )
    (root / "tool.py").write_text("import json\n")


def test_unmodelled_packages_lists_third_party_imports_no_spec_names(tmp_path):
    _unmodelled_repo(tmp_path)
    files = ["app/__init__.py", "app/helpers.py", "app/main.py", "tool.py"]
    assert deps.unmodelled_packages(tmp_path, files, load_rules()) == {"pyramid": 2}


def test_unmodelled_packages_scan_root_that_is_a_package(tmp_path):
    # The scan root's own __init__.py does not make its modules third-party.
    (tmp_path / "__init__.py").write_text("")
    (tmp_path / "helper.py").write_text("x = 1\n")
    (tmp_path / "main.py").write_text("import helper\nimport pyramid\n")
    files = ["__init__.py", "helper.py", "main.py"]
    assert deps.unmodelled_packages(tmp_path, files, load_rules()) == {"pyramid": 1}


# A made-up Go advisory: OSV's Go records name the vulnerable functions per package.
GO_ADVISORY = {
    "id": "GO-2099-0001",
    "summary": "html.Parse loops on crafted input",
    "aliases": ["CVE-2099-0002"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
    "affected": [
        {
            "package": {"name": "golang.org/x/net", "ecosystem": "Go"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.23.0"}]}],
            "ecosystem_specific": {
                "imports": [{"path": "golang.org/x/net/html", "symbols": ["Parse"]}]
            },
        }
    ],
}
GO_MOD = "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/net v0.20.0\n"
GO_PARSES = (
    'package main\n\nimport (\n\t"net/http"\n\n\t"golang.org/x/net/html"\n)\n\n'
    "func handle(w http.ResponseWriter, r *http.Request) {\n\thtml.Parse(r.Body)\n}\n"
)


def _go_repo(tmp_path, code: str):
    (tmp_path / "go.mod").write_text(GO_MOD)
    (tmp_path / "main.go").write_text(code)
    return tmp_path


def _scan_go(repo):
    edges, _ = resolve_go.resolve_calls(repo, cache=False)
    return deps.scan_deps(repo, None, network=True, go_edges=edges)


needs_go_engine = pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")


def test_called_vulnerable_go_function_is_artifact_verified(tmp_path, osv):
    osv[GO_ADVISORY["id"]] = GO_ADVISORY
    (f,) = _scan_go(_go_repo(tmp_path, GO_PARSES))[0]
    assert f.rule == "dep-go-vulnerable.CVE-2099-0002"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line, f.sink.snippet) == ("main.go", 10, "html.Parse(r.Body)")
    assert "calls golang.org/x/net/html.Parse" in f.sink.note
    # The taint walk is Python's: for Go, input was not looked for, not found absent.
    assert "untrusted input not checked" in f.sink.note
    assert [a.kind for a in f.assumptions] == ["untrusted-input-not-shown"]


def test_uncalled_vulnerable_go_function_is_pattern_only(tmp_path, osv):
    osv[GO_ADVISORY["id"]] = GO_ADVISORY
    code = GO_PARSES.replace("html.Parse(r.Body)", "html.NewTokenizer(r.Body)")
    (f,) = _scan_go(_go_repo(tmp_path, code))[0]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.sink.file == "go.mod"
    assert "no resolved call reaches golang.org/x/net/html.Parse" in f.sink.note


def test_without_go_edges_a_go_finding_says_calls_were_not_resolved(tmp_path, osv):
    osv[GO_ADVISORY["id"]] = GO_ADVISORY
    (f,) = deps.scan_deps(_go_repo(tmp_path, GO_PARSES), None, network=True)[0]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert "calls were not resolved" in f.sink.note


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_with_sca_checks_go_reachability(tmp_path, osv):
    osv[GO_ADVISORY["id"]] = GO_ADVISORY
    result = scan(_go_repo(tmp_path, GO_PARSES), load_rules(), sca=True, cache=False)
    (f,) = [f for f in result.findings if f.rule.startswith("dep-")]
    # r.Body is request input: the call is reached, and so is its argument.
    assert f.rule == "dep-taint.CVE-2099-0002.http_input"
    assert (f.sink.file, f.sink.line) == ("main.go", 10)


GO_HANDLER = (
    'package main\n\nimport (\n\t"net/http"\n\t"regexp"\n\t"strings"\n\n'
    '\t"golang.org/x/net/html"\n)\n\nvar nameRE = regexp.MustCompile(`^[a-z]+$`)\n\n'
    "func handle(w http.ResponseWriter, r *http.Request) {\n"
    '\tq := r.URL.Query().Get("q")\n'
    "\t// guard\n"
    "\thtml.Parse(strings.NewReader(%s))\n"
    "}\n"
)
GO_GUARD = "if !nameRE.MatchString(q) {\n\t\treturn\n\t}"


def _dep_findings(repo):
    result = scan(repo, load_rules(), sca=True, cache=False)
    return [f for f in result.findings if f.rule.startswith("dep-")]


@needs_go_engine
def test_a_go_call_given_a_constant_is_artifact_verified_and_checked(tmp_path, osv):
    osv[GO_ADVISORY["id"]] = GO_ADVISORY
    (f,) = _dep_findings(_go_repo(tmp_path, GO_HANDLER % '"<p>"'))
    assert f.rule == "dep-go-vulnerable.CVE-2099-0002"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line) == ("main.go", 16)
    assert "called, no untrusted input found" in f.sink.note


@needs_go_engine
def test_request_input_reaching_a_vulnerable_go_function_is_taint_flow(tmp_path, osv):
    osv[GO_ADVISORY["id"]] = GO_ADVISORY
    (f,) = _dep_findings(_go_repo(tmp_path, GO_HANDLER % "q"))
    assert f.rule == "dep-taint.CVE-2099-0002.http_input"
    assert f.evidence_tier == EvidenceTier.taint_flow
    assert (f.flow[0].file, f.flow[0].line, f.flow[0].kind) == ("main.go", 14, StepKind.source)
    assert (f.sink.file, f.sink.line) == ("main.go", 16)
    assert "untrusted input reaches golang.org/x/net/html.Parse" in f.sink.note


@needs_go_engine
def test_a_guarded_go_flow_is_not_taint_flow(tmp_path, osv):
    osv[GO_ADVISORY["id"]] = GO_ADVISORY
    code = (GO_HANDLER % "q").replace("// guard", GO_GUARD)
    (f,) = _dep_findings(_go_repo(tmp_path, code))
    assert f.rule == "dep-go-vulnerable.CVE-2099-0002"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert "called, no untrusted input found" in f.sink.note


def test_discovery_leaves_out_excluded_manifests(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "requirements.txt").write_text("pyyaml==5.3.1\n")
    with opengrep.excluding(["examples"]):
        assert deps.discover(tmp_path)[1] == ["requirements.txt"]


def _have_node() -> bool:
    try:
        resolve_ts.find_node()
    except resolve_ts.ResolverError:
        return False
    return True


needs_node = pytest.mark.skipif(not _have_node(), reason="no Node runtime (set ROWAN2_NODE)")

# A made-up npm advisory: OSV's npm records name no vulnerable functions, so a call
# into the package is the most that can be shown.
NPM_ADVISORY = {
    "id": "GHSA-0000-0000-0001",
    "summary": "vulnlib renders untrusted markup",
    "aliases": ["CVE-2099-0003"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
    "affected": [
        {
            "package": {"name": "vulnlib", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
        }
    ],
}
NPM_RENDERS = (
    'import { render } from "vulnlib";\nexport function f(x: string) {\n  return render(x);\n}\n'
)


def _npm_repo(tmp_path, code: str, name: str = "vulnlib", types: str = "vulnlib"):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {name: "1.1.0"}}))
    pkg = tmp_path / "node_modules" / types
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"name": types, "version": "1.1.0"}))
    (pkg / "index.d.ts").write_text(
        "export declare function render(s: string): string;\n"
        "export declare function escape(s: string): string;\n"
    )
    (tmp_path / "app.ts").write_text(code)
    return tmp_path


def _scan_npm(repo):
    edges, _ = resolve_ts.resolve_calls(repo, cache=False)
    return deps.scan_deps(repo, None, network=True, ts_edges=edges)


@needs_node
def test_a_called_npm_package_says_its_api_is_in_use(tmp_path, osv):
    # Published after the PyPI-only vulnerable-function data, which says nothing of npm.
    osv[NPM_ADVISORY["id"]] = {**NPM_ADVISORY, "published": "2099-01-01T00:00:00Z"}
    (f,) = _scan_npm(_npm_repo(tmp_path, NPM_RENDERS))[0]
    assert f.rule == "dep-npm-vulnerable.CVE-2099-0003"
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.sink.file == "package.json"
    assert "package API in use (vulnlib/index.render, app.ts:3)" in f.sink.note
    assert "CVE-specific function unknown" in f.sink.note
    assert "newer than Rowan's vulnerable-function data" not in f.sink.note


@needs_node
def test_a_scoped_npm_package_called_through_its_types_says_its_api_is_in_use(tmp_path, osv):
    entry = {
        **NPM_ADVISORY["affected"][0],
        "package": {"name": "@acme/vulnlib", "ecosystem": "npm"},
    }
    osv[NPM_ADVISORY["id"]] = {**NPM_ADVISORY, "affected": [entry]}
    code = NPM_RENDERS.replace('"vulnlib"', '"@acme/vulnlib"')
    repo = _npm_repo(tmp_path, code, name="@acme/vulnlib", types="@types/acme__vulnlib")
    (f,) = _scan_npm(repo)[0]
    assert "package API in use (@types/acme__vulnlib/index.render, app.ts:3)" in f.sink.note


@needs_node
def test_an_uncalled_npm_package_is_pattern_only(tmp_path, osv):
    osv[NPM_ADVISORY["id"]] = NPM_ADVISORY
    code = "export function f(x: string) {\n  return x.trim();\n}\n"
    (f,) = _scan_npm(_npm_repo(tmp_path, code))[0]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert "package API in use" not in f.sink.note
    assert "CVE-specific function unknown" in f.sink.note


def test_without_ts_edges_an_npm_finding_says_reachability_is_not_checked(tmp_path, osv):
    osv[NPM_ADVISORY["id"]] = NPM_ADVISORY
    (f,) = deps.scan_deps(_npm_repo(tmp_path, NPM_RENDERS), None, network=True)[0]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert "reachability is not checked for npm packages" in f.sink.note


@needs_node
@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_with_sca_checks_npm_package_reachability(tmp_path, osv):
    osv[NPM_ADVISORY["id"]] = NPM_ADVISORY
    result = scan(_npm_repo(tmp_path, NPM_RENDERS), load_rules(), sca=True, cache=False)
    (f,) = [f for f in result.findings if f.rule.startswith("dep-npm-vulnerable")]
    assert "package API in use (vulnlib/index.render, app.ts:3)" in f.sink.note


# The same advisory with the vulnerable function in its structured data, as Go's
# records have it (OSV's npm records do not, today).
NPM_SYMBOLS = {
    **NPM_ADVISORY,
    "affected": [
        {
            **NPM_ADVISORY["affected"][0],
            "ecosystem_specific": {"imports": [{"path": "vulnlib", "symbols": ["render"]}]},
        }
    ],
}
NPM_HANDLER = (
    'import express from "express";\nimport { escape, render } from "vulnlib";\n\n'
    "const app = express();\nconst NAME_RE = /^[a-z]+$/;\n\n"
    'app.get("/r", (req, res) => {\n'
    "  const q = String(req.query.q);\n"
    "  // guard\n"
    "  res.end(%s);\n"
    "});\n"
)
NPM_GUARD = "if (!NAME_RE.test(q)) return res.status(400).end();"


def _npm_locked_repo(tmp_path, code: str):
    repo = _npm_repo(tmp_path, code)
    lock = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"vulnlib": "1.1.0"}},
            "node_modules/vulnlib": {"version": "1.1.0"},
        },
    }
    (repo / "package-lock.json").write_text(json.dumps(lock, indent=2))
    return repo


needs_ts_engine = pytest.mark.skipif(
    not _have_node() or opengrep.find_opengrep() is None, reason="needs Node and Opengrep"
)


@needs_node
def test_an_npm_call_to_another_function_is_pattern_only(tmp_path, osv):
    osv[NPM_SYMBOLS["id"]] = NPM_SYMBOLS
    (f,) = _scan_npm(_npm_locked_repo(tmp_path, NPM_HANDLER % "escape(q)"))[0]
    assert f.evidence_tier == EvidenceTier.pattern_only
    assert f.sink.file == "package-lock.json"
    assert "no resolved call reaches vulnlib.render" in f.sink.note


@needs_node
def test_a_called_vulnerable_npm_function_is_artifact_verified(tmp_path, osv):
    osv[NPM_SYMBOLS["id"]] = NPM_SYMBOLS
    (f,) = _scan_npm(_npm_locked_repo(tmp_path, NPM_HANDLER % "render(q)"))[0]
    assert f.rule == "dep-npm-vulnerable.CVE-2099-0003"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line) == ("app.ts", 10)
    assert "calls vulnlib/index.render, a vulnerable function of vulnlib" in f.sink.note
    assert "untrusted input not checked" in f.sink.note
    assert [a.kind for a in f.assumptions] == ["untrusted-input-not-shown"]


@needs_ts_engine
def test_an_npm_call_given_a_constant_is_artifact_verified_and_checked(tmp_path, osv):
    osv[NPM_SYMBOLS["id"]] = NPM_SYMBOLS
    (f,) = _dep_findings(_npm_locked_repo(tmp_path, NPM_HANDLER % 'render("<p>")'))
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert (f.sink.file, f.sink.line) == ("app.ts", 10)
    assert "called, no untrusted input found" in f.sink.note


@needs_ts_engine
def test_request_input_reaching_a_vulnerable_npm_function_is_taint_flow(tmp_path, osv):
    osv[NPM_SYMBOLS["id"]] = NPM_SYMBOLS
    (f,) = _dep_findings(_npm_locked_repo(tmp_path, NPM_HANDLER % "render(q)"))
    assert f.rule == "dep-taint.CVE-2099-0003.http_input"
    assert f.evidence_tier == EvidenceTier.taint_flow
    assert (f.flow[0].file, f.flow[0].kind) == ("app.ts", StepKind.source)
    assert (f.sink.file, f.sink.line) == ("app.ts", 10)
    assert "untrusted input reaches vulnlib/index.render" in f.sink.note


@needs_ts_engine
def test_a_guarded_npm_flow_is_not_taint_flow(tmp_path, osv):
    osv[NPM_SYMBOLS["id"]] = NPM_SYMBOLS
    code = (NPM_HANDLER % "render(q)").replace("// guard", NPM_GUARD)
    (f,) = _dep_findings(_npm_locked_repo(tmp_path, code))
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert "called, no untrusted input found" in f.sink.note


# Controls for scripts/vuln_symbols_curated.json, against the shipped pack. Each stub
# defines a curated function in the module its real release does (anyio 4.14.0,
# ecdsa 0.19.1, httplib2 0.31.0, mcp 1.29.0, filelock 4.2.0, Pillow 12.2.0,
# nltk 3.9.2, starlette 1.3.0, accelerate 1.14.0) and exports it the same way.
CURATED_STUBS = {
    "anyio/__init__.py": (
        "from ._core._sockets import connect_tcp as connect_tcp\n"
        "from ._core._subprocesses import open_process as open_process\n"
        "from ._core._subprocesses import run_process as run_process\n"
    ),
    "anyio/_core/__init__.py": "",
    "anyio/_core/_sockets.py": "async def connect_tcp(host, port, tls=False): ...\n",
    "anyio/_core/_subprocesses.py": (
        "async def run_process(command): ...\nasync def open_process(command): ...\n"
    ),
    "anyio/streams/__init__.py": "",
    "anyio/streams/tls.py": (
        "class TLSStream:\n    @classmethod\n    async def wrap(cls, stream): ...\n"
    ),
    "ecdsa/__init__.py": "from .ecdh import ECDH\nfrom .keys import SigningKey\n",
    "ecdsa/ecdh.py": "class ECDH:\n    def generate_sharedsecret_bytes(self): ...\n",
    "ecdsa/keys.py": (
        "class SigningKey:\n"
        "    @classmethod\n"
        "    def generate(cls) -> 'SigningKey': ...\n"
        "    def sign_digest(self, digest): ...\n"
    ),
    "httplib2/__init__.py": "class Http:\n    def request(self, uri): ...\n",
    "mcp/__init__.py": "",
    "mcp/client/__init__.py": "",
    "mcp/client/session.py": "class ClientSession:\n    async def call_tool(self, name): ...\n",
    "mcp/client/session_group.py": (
        "class ClientSessionGroup:\n    async def call_tool(self, name): ...\n"
    ),
    "mcp/client/sse.py": "def sse_client(url): ...\n",
    "mcp/client/streamable_http.py": (
        "def streamable_http_client(url): ...\ndef streamablehttp_client(url): ...\n"
    ),
    "mcp/server/__init__.py": "",
    "mcp/server/websocket.py": "def websocket_server(scope, receive, send): ...\n",
    "mcp/server/auth/__init__.py": "",
    "mcp/server/auth/settings.py": "class AuthSettings:\n    def __init__(self, **kw): ...\n",
    "mcp/server/fastmcp/__init__.py": "from .server import FastMCP\n",
    "mcp/server/fastmcp/server.py": "class FastMCP:\n    def __init__(self, name): ...\n",
    "mcp/server/streamable_http_manager.py": (
        "class StreamableHTTPSessionManager:\n    def __init__(self, app): ...\n"
    ),
    "filelock/__init__.py": (
        "from ._async_read_write import AsyncReadWriteLock\n"
        "from ._read_write import ReadWriteLock\n"
    ),
    "filelock/_read_write.py": "class ReadWriteLock:\n    def __init__(self, path): ...\n",
    "filelock/_async_read_write.py": (
        "class AsyncReadWriteLock:\n    def __init__(self, path): ...\n"
    ),
    "PIL/__init__.py": "",
    "PIL/Image.py": (
        "class Image:\n"
        "    def save(self, fp): ...\n"
        "    def transform(self, size, method): ...\n"
        "    def thumbnail(self, size): ...\n"
        "    def draft(self, mode, size): ...\n"
        "    def quantize(self, palette=None): ...\n"
        "    def paste(self, im): ...\n"
        "    def crop(self, box): ...\n"
        "def open(fp) -> Image: ...\n"
        "def merge(mode, bands) -> Image: ...\n"
    ),
    "PIL/ImageFilter.py": "".join(
        f"class {name}:\n    def __init__(self, size=3): ...\n"
        for name in ("MedianFilter", "MinFilter", "MaxFilter", "RankFilter")
    ),
    "PIL/ImageMorph.py": "class MorphOp:\n    def apply(self, image): ...\n",
    "PIL/JpegImagePlugin.py": (
        "from PIL import Image\n\n"
        "class JpegImageFile(Image.Image):\n"
        "    def __init__(self, fp): ...\n"
        "    def draft(self, mode, size): ...\n"
    ),
    "nltk/__init__.py": "from . import data\n",
    "nltk/data.py": "def load(resource_url): ...\n",
    "nltk/tokenize/__init__.py": "from .casual import TweetTokenizer, casual_tokenize\n",
    "nltk/tokenize/casual.py": (
        "class TweetTokenizer:\n    def tokenize(self, text): ...\ndef casual_tokenize(text): ...\n"
    ),
    "nltk/classify/__init__.py": "",
    "nltk/classify/weka.py": (
        "class WekaClassifier:\n    @classmethod\n    def train(cls, model_filename, featuresets): ...\n"
    ),
    "starlette/__init__.py": "",
    "starlette/requests.py": "class Request:\n    async def form(self): ...\n",
    "accelerate/__init__.py": (
        "from .big_modeling import load_checkpoint_and_dispatch\n"
        "from .utils import load_checkpoint_in_model\n"
    ),
    "accelerate/big_modeling.py": "def load_checkpoint_and_dispatch(model, checkpoint): ...\n",
    "accelerate/utils/__init__.py": "from .modeling import load_checkpoint_in_model\n",
    "accelerate/utils/modeling.py": "def load_checkpoint_in_model(model, checkpoint): ...\n",
}
CURATED_REQUIREMENTS = (
    "anyio==4.14.0\necdsa==0.19.1\nhttplib2==0.31.0\nmcp==1.29.0\nfilelock==4.2.0\n"
    "pillow==12.2.0\nnltk==3.9.2\nstarlette==1.3.0\naccelerate==1.14.0\n"
)
CURATED_IMPORTS = """\
import anyio
from anyio.streams.tls import TLSStream
from ecdsa import ECDH, SigningKey
import httplib2
from mcp.client.session import ClientSession
from mcp.client.session_group import ClientSessionGroup
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client, streamablehttp_client
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.websocket import websocket_server
from filelock import AsyncReadWriteLock, ReadWriteLock
from PIL import Image, ImageFilter, ImageMorph
from PIL.JpegImagePlugin import JpegImageFile
import nltk
from nltk.classify.weka import WekaClassifier
from nltk.tokenize import TweetTokenizer, casual_tokenize
from starlette.requests import Request
from accelerate import load_checkpoint_and_dispatch, load_checkpoint_in_model
"""
# Positive control: calls every curated function, as an application would.
CURATED_CALLS = """
async def handle(path: str, request: Request, session: ClientSession, group: ClientSessionGroup):
    await anyio.connect_tcp(path, 443, tls=True)
    await TLSStream.wrap(None)
    await anyio.run_process([path])
    await anyio.open_process([path])
    SigningKey.generate().sign_digest(b"")
    ECDH().generate_sharedsecret_bytes()
    httplib2.Http().request(path)
    await session.call_tool(path)
    await group.call_tool(path)
    ClientSessionGroup()
    sse_client(path)
    streamable_http_client(path)
    streamablehttp_client(path)
    AuthSettings(issuer_url=path)
    FastMCP(path)
    StreamableHTTPSessionManager(None)
    websocket_server(None, None, None)
    ReadWriteLock(path)
    AsyncReadWriteLock(path)
    im = Image.open(path)
    im.save(path)
    ImageFilter.MedianFilter()
    ImageFilter.MinFilter()
    ImageFilter.MaxFilter()
    ImageFilter.RankFilter()
    ImageMorph.MorphOp().apply(im)
    im.transform((1, 1), 0)
    im.thumbnail((1, 1))
    im.draft("RGB", (1, 1))
    JpegImageFile(path).draft("RGB", (1, 1))
    Image.merge("RGB", [im])
    im.quantize(palette=im)
    im.paste(im)
    im.crop((0, 0, 1, 1))
    nltk.data.load(path)
    TweetTokenizer().tokenize(path)
    casual_tokenize(path)
    WekaClassifier.train(path, [])
    await request.form()
    load_checkpoint_and_dispatch(None, path)
    load_checkpoint_in_model(None, path)
"""
# Negative control: every package installed and imported, nothing called.
CURATED_UNCALLED = "\n\ndef handle(path):\n    return path\n"


CURATED = Path(deps.__file__).parents[1] / "scripts" / "vuln_symbols_curated.json"


def _curated() -> list[dict]:
    return json.loads(CURATED.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def curated_env(tmp_path_factory):
    """A venv with the stubs installed: the interpreter Rowan is given (--python)."""
    env = tmp_path_factory.mktemp("curated") / "env"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(env)], check=True)
    (site,) = (env / "lib").glob("python*/site-packages")
    for rel, code in CURATED_STUBS.items():
        (site / rel).parent.mkdir(parents=True, exist_ok=True)
        (site / rel).write_text(code)
    return env / "bin" / "python"


def _curated_osv(osv):
    """osv.dev's records for the curated advisories: every version affected, and a text
    that names no function, so the pack is the only source of one."""
    osv.clear()
    for entry in _curated():
        osv[entry["ids"][-1]] = {
            "id": entry["ids"][-1],
            "summary": "vulnerable",
            "details": "Unsafe handling.",
            "aliases": entry["ids"][:-1],
            "affected": [
                {
                    "package": {"name": entry["package"], "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                }
            ],
        }


def _curated_scan(tmp_path, python, code):
    (tmp_path / "requirements.txt").write_text(CURATED_REQUIREMENTS)
    (tmp_path / "app.py").write_text(CURATED_IMPORTS + code)
    resolver = Resolver(tmp_path, python, cache=False)
    try:
        findings, _ = deps.scan_deps(tmp_path, resolver, network=True)
        return findings, resolver.edges()
    finally:
        resolver.close()


@needs_langserver
def test_curated_functions_called_are_artifact_verified(tmp_path, osv, curated_env):
    _curated_osv(osv)
    findings, edges = _curated_scan(tmp_path, curated_env, CURATED_CALLS)
    callees = [e.callee for e in edges if e.callee and e.callee_file is None]
    for entry in _curated():
        # every curated function is what a call in the app resolves to
        for symbol in entry["symbols"]:
            assert any(deps._matches(c, symbol, entry["package"]) for c in callees), symbol
    by_rule = {f.rule.split(".", 1)[1]: f for f in findings}
    assert len(by_rule) == len(_curated())
    for f in by_rule.values():
        assert f.evidence_tier == EvidenceTier.artifact_verified, f.sink.note
        assert ": calls " in f.sink.note
        assert schema._reachability(f) == "called"


@needs_langserver
def test_curated_functions_never_called_are_pattern_only(tmp_path, osv, curated_env):
    _curated_osv(osv)
    findings, _ = _curated_scan(tmp_path, curated_env, CURATED_UNCALLED)
    assert len(findings) == len(_curated())
    for f in findings:
        assert f.evidence_tier == EvidenceTier.pattern_only
        assert "; no resolved call reaches " in f.sink.note
        assert schema._reachability(f) == "no_resolved_call"


# Through libraries (docs/v2/dep-summaries.md): the repo calls an installed library that
# calls yaml.load. The environment is a venv with stub distributions.
WRAPPER = """import yaml


def read(text):
    return yaml.load(text)


def version():
    return "1.0"
"""
LAZY_WRAPPER = """import yaml


def read(loader, text):
    return loader.load(text)
"""


def _wrapper_env(tmp_path, wrapper: str):
    from test_summaries import _dist

    env = tmp_path / "env"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(env)], check=True)
    (site,) = (env / "lib").glob("python*/site-packages")
    _dist(site, "pyyaml", "5.3.1", {"yaml/__init__.py": "def load(s):\n    return s\n"})
    _dist(site, "yamlwrapper", "1.0", {"yamlwrapper/__init__.py": wrapper})
    return env / "bin" / "python"


@needs_langserver
@pytest.mark.parametrize(
    ("wrapper", "call", "reachability"),
    [
        (WRAPPER, "yamlwrapper.read(text)", "called"),
        (WRAPPER, "yamlwrapper.version()", "no_resolved_call"),
        (LAZY_WRAPPER, "yamlwrapper.read(None, text)", "dependency_may_call"),
    ],
)
def test_a_call_through_an_installed_library_reaches_the_vulnerable_function(
    tmp_path, osv, wrapper, call, reachability
):
    python = _wrapper_env(tmp_path, wrapper)
    code = f"import yamlwrapper\n\n\ndef handle(text):\n    return {call}\n"
    (tmp_path / "repo").mkdir()
    repo = _locked_yaml_repo(tmp_path / "repo", code, ["yamlwrapper"])
    resolver = Resolver(repo, python, cache=False)
    try:
        findings, _ = deps.scan_deps(repo, resolver, network=True)
    finally:
        resolver.close()
    (f,) = [f for f in findings if "-vulnerable." in f.rule]
    assert schema._reachability(f) == reachability
    if reachability == "called":
        assert f.evidence_tier == EvidenceTier.artifact_verified
        assert "calls yamlwrapper.read, which calls yaml.load" in f.sink.note


@needs_langserver
def test_the_summary_budget_leaves_a_cve_may_call_and_counts_a_bound(tmp_path, osv, monkeypatch):
    monkeypatch.setattr(deps.summaries, "MAX_SUMMARIES", 0)
    python = _wrapper_env(tmp_path, WRAPPER)
    code = "import yamlwrapper\n\n\ndef handle(text):\n    return yamlwrapper.version()\n"
    (tmp_path / "repo").mkdir()
    repo = _locked_yaml_repo(tmp_path / "repo", code, ["yamlwrapper"])
    resolver = Resolver(repo, python, cache=False)
    try:
        findings, coverage = deps.scan_deps(repo, resolver, network=True)
    finally:
        resolver.close()
    (f,) = [f for f in findings if "-vulnerable." in f.rule]
    assert schema._reachability(f) == "dependency_may_call"  # not no_resolved_call
    assert coverage.bounds_hit >= 1


def _write_tree(root: Path, files: dict[str, str]) -> list[str]:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return sorted(files)


def test_a_workspace_member_is_covered_by_the_root_lockfile(tmp_path):
    # Cargo, pnpm and npm workspaces keep one lockfile at the root; it lists each
    # member (Cargo by crate name, pnpm and npm by folder), so the member's loose
    # ranges add only duplicates of what the lockfile pins.
    pkg = '{"dependencies": {"left-pad": "^1.0.0"}}'
    files = _write_tree(
        tmp_path,
        {
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
            "Cargo.lock": (
                '[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "rustls"\nversion = "0.23.46"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            ),
            "crates/app/Cargo.toml": '[package]\nname = "app"\n\n[dependencies]\nrustls = "0.23"\n',
            "crates/stray/Cargo.toml": '[package]\nname = "stray"\n\n[dependencies]\nrustls = "0.23"\n',
            # A crates.io package sharing a name is not a member.
            "crates/rustls/Cargo.toml": '[package]\nname = "rustls"\n\n[dependencies]\nring = "0.17"\n',
            "pnpm-lock.yaml": (
                "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  web:\n    dependencies: {}\n"
                "packages:\n  left-pad@1.3.0: {}\n"
            ),
            "package.json": pkg,
            "web/package.json": pkg,
            "tools/package.json": pkg,
            "npmws/package-lock.json": json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"": {}, "app": {}, "node_modules/left-pad": {"version": "1.3.0"}},
                }
            ),
            "npmws/package.json": pkg,
            "npmws/app/package.json": pkg,
        },
    )
    kept = deps._prefer_lockfiles(v1_sca.SCAPass(scan_root=tmp_path), tmp_path, files)
    assert kept == [
        "Cargo.lock",
        "crates/rustls/Cargo.toml",
        "crates/stray/Cargo.toml",
        "npmws/package-lock.json",
        "pnpm-lock.yaml",
        "tools/package.json",
    ]


def test_a_workspace_lockfile_without_packages_covers_nothing(tmp_path):
    files = _write_tree(
        tmp_path,
        {
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  web: {}\n",
            "web/package.json": '{"dependencies": {"left-pad": "^1.0.0"}}',
        },
    )
    kept = deps._prefer_lockfiles(v1_sca.SCAPass(scan_root=tmp_path), tmp_path, files)
    assert "web/package.json" in kept


def test_the_nearest_workspace_lockfile_decides(tmp_path):
    lock = '[[package]]\nname = "core"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+x"\n'
    files = _write_tree(
        tmp_path,
        {
            "Cargo.lock": lock,
            "tools/Cargo.lock": lock.replace('"core"', '"other"'),
            "tools/core/Cargo.toml": '[package]\nname = "core"\n\n[dependencies]\nserde = "1"\n',
        },
    )
    kept = deps._prefer_lockfiles(v1_sca.SCAPass(scan_root=tmp_path), tmp_path, files)
    assert "tools/core/Cargo.toml" in kept


def test_spec_packages_includes_metavariable_method_patterns():
    rules = load_rules()
    assert "kernels" in deps._spec_packages(rules)
    assert (
        deps.unmodelled_packages(
            Path("tests/v2/fixtures/rules/code"), ["http_kernels_load.py"], rules
        )
        == {}
    )
