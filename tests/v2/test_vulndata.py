"""The vulnerable-function data pack: the fix-commit miner in
scripts/build_vuln_symbols.py (on a recorded patch and post-fix file, offline) and
the rowan2.vulndata loader."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from rowan2 import vulndata
from rowan2.vulndata import VulnSymbol

_ROOT = Path(__file__).resolve().parents[2]
_FIXTURES = Path(__file__).parent / "fixtures" / "vulndata"
_spec = importlib.util.spec_from_file_location(
    "build_vuln_symbols", _ROOT / "scripts" / "build_vuln_symbols.py"
)
build = importlib.util.module_from_spec(_spec)
sys.modules["build_vuln_symbols"] = build
_spec.loader.exec_module(build)

_SHA = "0123456789abcdef0123456789abcdef01234567"


class _Recorded:
    """Serves the recorded patch and post-fix file; anything else is missing."""

    requests = failures = 0

    def get(self, url, path):
        if url == f"https://github.com/yaml/pyyaml/commit/{_SHA[:10]}.patch":
            return (_FIXTURES / "fix.patch").read_bytes()
        if url == f"https://raw.githubusercontent.com/yaml/pyyaml/{_SHA}/lib/yaml/constructor.py":
            return (_FIXTURES / "constructor.py").read_bytes()
        return None


def test_miner_finds_changed_bodies_only():
    """A body change counts, also inside a nested function; a signature-only,
    comment-only or docstring change does not, and neither does a test file."""
    found = build.mine_commit(_Recorded(), "yaml", "pyyaml", _SHA[:10], "pyyaml")
    assert found == {"yaml.constructor.FullConstructor.find_python_name", "yaml.constructor.load"}


def test_miner_attributes_deleted_lines():
    source = "def a(x):\n    y = x\n    return y\n\n\ndef b():\n    return 1\n"
    # line 3 deleted from a's body; a deleted last line of b; a deleted comment
    deleted = [(3, "    check(x)"), (8, "    audit()"), (2, "    # note")]
    assert build.changed_functions(source, {}, deleted) == {"a", "b"}
    # a deleted top-level line after b is not b's
    assert build.changed_functions(source, {}, [(8, "audit()")]) == set()


def test_module_paths_use_the_real_import_name():
    assert build.module_for("lib/yaml/constructor.py", "PyYAML") == "yaml.constructor"
    assert build.module_for("src/PIL/Image.py", "pillow") == "PIL.Image"
    assert build.module_for("django/test/client.py", "django") == "django.test.client"
    assert build.module_for("tests/yaml/x.py", "pyyaml") is None
    assert build.module_for("lib/yaml/tests/x.py", "pyyaml") is None
    assert build.module_for("lib/yaml/__init__.py", "pyyaml") == "yaml"
    assert build.module_for("docs/conf.py", "pyyaml") is None
    path = (
        "llama-index-integrations/vector_stores/llama-index-vector-stores-duckdb/"
        "llama_index/vector_stores/duckdb/base.py"
    )
    assert (
        build.module_for(path, "llama-index-vector-stores-duckdb")
        == "llama_index.vector_stores.duckdb.base"
    )
    assert build.module_for(path, "llama-index-core") is None
    assert build.module_for("libs/core/langchain_core/load/load.py", "langchain") is None


def test_fix_commit_references():
    record = {
        "references": [
            {"url": f"https://github.com/yaml/pyyaml/commit/{_SHA}"},
            {"url": f"https://github.com/o/r/pull/7/commits/{_SHA[:12]}"},
            {"url": "https://github.com/../x/commit/abcdef1"},
            {"url": "https://example.com/commit/abcdef1"},
        ],
        "affected": [
            {
                "ranges": [
                    {
                        "type": "GIT",
                        "repo": "https://github.com/yaml/pyyaml.git",
                        "events": [{"introduced": "0"}, {"fixed": "ABCDEF1"}],
                    }
                ]
            }
        ],
    }
    assert build.fix_commits(record) == {
        ("yaml", "pyyaml", _SHA),
        ("o", "r", _SHA[:12]),
        ("yaml", "pyyaml", "abcdef1"),
    }


def test_osv_symbol_shapes_and_matching():
    entry = {
        "ecosystem_specific": {
            "symbols": ["yaml.load"],
            "imports": [
                {"path": "mlflow.pyfunc", "symbols": ["load_model"]},
                {"modules": ["PIL", "PIL.ImageFont"], "attribute": "ImageFont"},
            ],
        }
    }
    assert build.osv_symbols(entry) == {
        "yaml.load",
        "mlflow.pyfunc.load_model",
        "PIL.ImageFont",
        "PIL.ImageFont.ImageFont",
    }
    assert build.symbol_match("pkg.sub.Class.run", "pkg.Class.run")
    assert build.symbol_match("pkg.sub.Class.run", "run")
    assert not build.symbol_match("pkg.sub.Class.run", "other.Class.run")
    assert not build.symbol_match("pkg.sub.Class.stop", "pkg.Class.run")


def test_advisory_text_mentions():
    assert build.mentioned("yaml.constructor.load", "calling `load` on input")
    assert build.mentioned("yaml.load", "yaml.load() runs code")
    assert build.mentioned("x.find_python_name", "find_python_name allows any name")
    assert not build.mentioned("x.load", "an attacker can load a crafted file")
    assert build.mentioned("x.Loader.__init__", "constructing `Loader` is unsafe")


def _records():
    return [
        {
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2020-1747"],
            "modified": "2024-01-02T00:00:00Z",
            "summary": "Arbitrary code execution in find_python_name",
            "references": [{"url": f"https://github.com/yaml/pyyaml/commit/{_SHA[:10]}"}],
            "affected": [{"package": {"ecosystem": "PyPI", "name": "PyYAML"}}],
        },
        {
            "id": "PYSEC-2020-96",
            "aliases": ["CVE-2020-1747", "GHSA-aaaa-bbbb-cccc"],
            "modified": "2024-01-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "pyyaml"}}],
        },
    ]


def test_build_is_deterministic_and_grades_confidence():
    first = build.build(_records(), _Recorded())
    second = build.build(list(reversed(_records())), _Recorded())
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    table, aliases, stats = first
    assert aliases == {"GHSA-aaaa-bbbb-cccc": "CVE-2020-1747", "PYSEC-2020-96": "CVE-2020-1747"}
    # two functions changed and the text names one: both high
    assert table["pyyaml"]["CVE-2020-1747"] == [
        {
            "qualname": "yaml.constructor.FullConstructor.find_python_name",
            "source": "fix-commit",
            "confidence": "high",
        },
        {"qualname": "yaml.constructor.load", "source": "fix-commit", "confidence": "high"},
    ]
    assert stats["coverage"]["advisories_with_symbols"] == 1


def test_build_low_confidence_when_text_names_nothing():
    records = _records()
    records[0]["summary"] = "Arbitrary code execution"
    table, _, _ = build.build(records, _Recorded())
    assert {e["confidence"] for e in table["pyyaml"]["CVE-2020-1747"]} == {"low"}


@pytest.fixture
def pack(tmp_path, monkeypatch):
    doc = {
        "header": {},
        "aliases": {"GHSA-x": "CVE-1", "PYSEC-1": "CVE-1"},
        "symbols": {
            "pypi": {
                "pyyaml": {
                    "CVE-1": [
                        {"qualname": "yaml.load", "source": "osv", "confidence": "high"},
                        {"qualname": "yaml.a", "source": "fix-commit", "confidence": "low"},
                    ],
                    "GHSA-only": [
                        {"qualname": "yaml.b", "source": "fix-commit", "confidence": "high"}
                    ],
                }
            }
        },
    }
    path = tmp_path / "vuln_symbols.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(vulndata, "_DATA", path)
    vulndata._load.cache_clear()
    yield
    vulndata._load.cache_clear()


def test_loader_resolves_aliases_and_names(pack):
    want = [
        VulnSymbol("CVE-1", "yaml.a", "fix-commit", "low"),
        VulnSymbol("CVE-1", "yaml.load", "osv", "high"),
    ]
    assert vulndata.symbols("PyPI", "PyYAML", ["GHSA-x"]) == want
    assert vulndata.symbols("pypi", "pyyaml", ["PYSEC-1", "CVE-1", "GHSA-x"]) == want
    assert vulndata.symbols("PyPI", "pyyaml", iter(["GHSA-only", "GHSA-x"]))[0] == VulnSymbol(
        "CVE-1", "yaml.a", "fix-commit", "low"
    )
    assert vulndata.symbols("PyPI", "py_yaml", ["CVE-1"]) == []
    assert vulndata.symbols("npm", "pyyaml", ["CVE-1"]) == []
    assert vulndata.symbols("PyPI", "pyyaml", ["CVE-404"]) == []
    assert vulndata.symbols("PyPI", "pyyaml", "GHSA-x") == want


def test_loader_is_deterministic(pack):
    ids = ["GHSA-only", "GHSA-x", "PYSEC-1"]
    runs = [vulndata.symbols("PyPI", "pyyaml", order) for order in (ids, ids[::-1])]
    assert runs[0] == runs[1]
    assert [s.qualname for s in runs[0]] == ["yaml.a", "yaml.load", "yaml.b"]


def test_shipped_pack_loads_with_attribution():
    vulndata._load.cache_clear()
    data = vulndata._load()
    header = data["header"]
    assert {s["license"] for s in header["sources"]} == {"CC-BY-4.0"}
    assert header["osv_snapshot"] and header["script_version"]
    for package, advisories in data["symbols"]["pypi"].items():
        for advisory, entries in advisories.items():
            got = vulndata.symbols("PyPI", package, [advisory])
            assert len(got) == len(entries)
            assert all(s.source in {"osv", "fix-commit", "curated"} for s in got)
            assert all(s.confidence in {"high", "low"} for s in got)
