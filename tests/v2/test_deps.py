"""Tests for dependency CVE checking (rowan2.deps) over v1's SCA pass.

Offline: osv.dev is replaced by fakes of httpx.post (querybatch) and httpx.get (the
full advisory record). The advisory below is made up for the tests."""

import hashlib

import httpx
import pytest
from click.testing import CliRunner

import rowan.passes.sca as v1_sca
from rowan2 import deps, opengrep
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
    assert f.rule == "dep-pypi-vulnerable"
    assert f.cwe == "CWE-502"
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert f.severity == Severity.critical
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


def test_known_malicious_package_is_artifact_verified_critical(tmp_path, osv):
    osv[MALWARE["id"]] = MALWARE
    repo = _repo(tmp_path, SAFE_LOAD)
    (repo / "requirements.txt").write_text("pyyaml==5.3.1\nevilpkg==1.0.0\n")
    findings, _ = deps.scan_deps(repo, None, network=True)
    (f,) = [f for f in findings if "MAL-2099-1" in f.sink.note]
    assert f.evidence_tier == EvidenceTier.artifact_verified
    assert f.severity == Severity.critical
    assert [(s.file, s.line, s.kind) for s in f.flow] == [("requirements.txt", 2, StepKind.sink)]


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
    assert coverage.failed_files == ["requirements.txt"]


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_cli_without_sca_says_dependencies_were_not_checked(tmp_path, no_network):
    result = CliRunner().invoke(main, ["scan", str(_repo(tmp_path, SAFE_LOAD))])
    assert result.exit_code == 0, result.output
    assert "dependencies: 0 parsed, 1 failed or skipped" in result.output
    assert "not analyzed: requirements.txt" in result.output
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
    assert '"version-range"' in first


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
    ],
)
def test_callee_matching(callee, entry, package, expected):
    assert deps._matches(callee, entry, package) is expected
