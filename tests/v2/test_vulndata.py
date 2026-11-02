"""The vulnerable-function data pack: the fix-commit miner in
scripts/build_vuln_symbols.py (on a recorded patch and post-fix file, offline) and
the rowan2.vulndata loader."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from rowan2 import vulndata
from rowan2.resolve_py import LangserverError, find_langserver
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


def test_curated_entries_join_the_table_under_the_canonical_id():
    records = _records()
    table, aliases, _ = build.build(records, _Recorded())
    curated = [
        # OSV knows the advisory: a curated id lands on its canonical CVE, and a
        # function mining found keeps its fix-commit entry.
        {
            "package": "PyYAML",
            "ids": ["GHSA-aaaa-bbbb-cccc", "GHSA-zzzz-zzzz-zzzz"],
            "symbols": ["yaml.constructor.load", "yaml.full_load"],
            "source": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        },
        # A package outside PACKAGES, with no OSV record: its lowest CVE is canonical.
        {
            "package": "other_pkg",
            "ids": ["GHSA-yyyy-yyyy-yyyy", "CVE-2099-2"],
            "symbols": ["other_pkg.api.Client"],
            "source": "https://github.com/advisories/GHSA-yyyy-yyyy-yyyy",
        },
    ]
    assert build.add_curated(table, aliases, records, curated) == {"advisories": 2, "symbols": 2}
    assert table["pyyaml"]["CVE-2020-1747"][-2:] == [
        {"qualname": "yaml.constructor.load", "source": "fix-commit", "confidence": "high"},
        {"qualname": "yaml.full_load", "source": "curated", "confidence": "high"},
    ]
    assert table["other-pkg"] == {
        "CVE-2099-2": [
            {"qualname": "other_pkg.api.Client", "source": "curated", "confidence": "high"}
        ]
    }
    assert aliases["GHSA-zzzz-zzzz-zzzz"] == "CVE-2020-1747"
    assert aliases["GHSA-yyyy-yyyy-yyyy"] == "CVE-2099-2"


def test_curated_entries_sit_beside_low_guesses_and_replace_earlier_runs():
    table = {
        "p": {
            "CVE-1": [
                {"qualname": "p.f", "source": "fix-commit", "confidence": "low"},
                {"qualname": "p.g", "source": "fix-commit", "confidence": "low"},
            ]
        }
    }
    entry = {"package": "p", "ids": ["CVE-1"], "symbols": ["p.f", "p.h"], "source": "https://x"}
    build.add_curated(table, {}, [], [entry])
    assert [(e["qualname"], e["confidence"]) for e in table["p"]["CVE-1"]] == [
        ("p.f", "low"),
        ("p.g", "low"),
        ("p.f", "high"),
        ("p.h", "high"),
    ]
    # p.f and p.h taken out of the curated file: a rerun leaves the mined guesses as
    # they were.
    counts = build.add_curated(table, {}, [], [{**entry, "symbols": ["p.h"]}])
    assert [(e["qualname"], e["confidence"]) for e in table["p"]["CVE-1"]] == [
        ("p.f", "low"),
        ("p.g", "low"),
        ("p.h", "high"),
    ]
    assert counts == {"advisories": 1, "symbols": 1}


@pytest.mark.parametrize(
    "bad",
    [
        {"symbols": ["os.system; x"]},
        {"symbols": []},
        {"ids": []},
        {"source": "http://example.com"},
        {"package": "../x"},
    ],
)
def test_a_malformed_curated_entry_stops_the_build(bad):
    entry = {"package": "p", "ids": ["CVE-1"], "symbols": ["p.f"], "source": "https://x", **bad}
    with pytest.raises(SystemExit):
        build.add_curated({}, {}, [], [entry])


def test_shipped_pack_has_every_curated_entry():
    """scripts/vuln_symbols_curated.json is in the shipped pack: every function under
    every id of its advisory, at high confidence. Each entry cites its source."""
    vulndata._load.cache_clear()
    curated = json.loads(build.CURATED.read_text(encoding="utf-8"))
    assert curated
    for entry in curated:
        assert entry["source"].startswith("https://github.com/advisories/GHSA-")
        assert entry["basis"]
        for advisory in entry["ids"]:
            got = vulndata.symbols("PyPI", entry["package"], [advisory])
            assert {s.qualname for s in got if s.confidence == "high"} >= set(entry["symbols"])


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
            assert all(s.source in {"osv", "fix-commit", "curated", "callgraph"} for s in got)
            assert all(bool(s.via) == (s.source == "callgraph") for s in got)
            assert all(s.confidence in {"high", "low"} for s in got)


# Public entry points (source "callgraph"): the release's calls, resolved by rowan2's own
# resolver, from public functions down to a mined vulnerable one.


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


needs_langserver = pytest.mark.skipif(
    not _have_langserver(), reason="no basedpyright-langserver (set ROWAN2_PYRIGHT)"
)
_VULN = "fakevulnpkg._internal.Constructor.construct"


def _entry_points(confidence="high"):
    table = {
        "fakevulnpkg": {
            "CVE-1": [{"qualname": _VULN, "source": "fix-commit", "confidence": confidence}]
        }
    }
    versions = {("fakevulnpkg", "CVE-1"): {"1.0", "0.9"}}
    asked = []

    def release(dist, version):
        asked.append((dist, version))
        return _FIXTURES / "callgraph"

    stats = build.add_entry_points(table, versions, release)
    return table["fakevulnpkg"]["CVE-1"], stats, asked


@needs_langserver
def test_public_functions_that_reach_a_vulnerable_one_are_entry_points():
    """api.load reaches the vulnerable method in 2 calls through a private helper. Not
    entry points: a name left out of __all__, a private method, a function in a private
    module, and anything that does not reach it."""
    entries, stats, asked = _entry_points()
    assert asked == [("fakevulnpkg", "1.0")]
    assert {e["qualname"]: e for e in entries if e["source"] == "callgraph"} == {
        "fakevulnpkg.api.load": {
            "qualname": "fakevulnpkg.api.load",
            "source": "callgraph",
            "confidence": "high",
            "via": ["fakevulnpkg.api._prepare", _VULN],
        },
        "fakevulnpkg.api.Loader.run": {
            "qualname": "fakevulnpkg.api.Loader.run",
            "source": "callgraph",
            "confidence": "high",
            "via": ["fakevulnpkg.api.load", "fakevulnpkg.api._prepare", _VULN],
        },
        "fakevulnpkg.util.far": {
            "qualname": "fakevulnpkg.util.far",
            "source": "callgraph",
            "confidence": "high",
            "via": [
                "fakevulnpkg.api.Loader.run",
                "fakevulnpkg.api.load",
                "fakevulnpkg.api._prepare",
                _VULN,
            ],
        },
    }
    assert [e["qualname"] for e in entries] == sorted(e["qualname"] for e in entries)
    assert stats["advisories_with_entry_points"] == 1
    assert stats["paths_by_length"] == {"2": 1, "3": 1, "4": 1}


@needs_langserver
def test_entry_points_from_a_low_symbol_are_low_and_bounded(monkeypatch):
    monkeypatch.setattr(build, "DEPTH", 3)
    entries, _, _ = _entry_points("low")
    found = {e["qualname"]: e["confidence"] for e in entries if e["source"] == "callgraph"}
    assert found == {"fakevulnpkg.api.load": "low", "fakevulnpkg.api.Loader.run": "low"}


@needs_langserver
def test_a_guessed_shorter_path_does_not_hide_a_type_resolved_one():
    """api calls vuln through a guessed edge (an override) and through helper, which
    is type-resolved: the entry point keeps the good path, not the shorter guess."""
    from rowan2.resolve_py import CallEdge

    calls = [
        CallEdge("m.api", "m.py", 2, 4, "m.vuln", "m.py", 9, "override"),
        CallEdge("m.api", "m.py", 3, 4, "m.helper", "m.py", 5, "type-resolved"),
        CallEdge("m.helper", "m.py", 6, 4, "m.vuln", "m.py", 9, "type-resolved"),
    ]

    class Resolver:
        def calls_to(self, funcs):
            return [e for e in calls if ("m.py", e.callee) in funcs]

    every = {"m.api": "m.py", "m.helper": "m.py", "m.vuln": "m.py"}
    got = build.entry_points(Resolver(), every, {"m.api", "m.helper"}, {"m.vuln": True})
    assert got["m.api"] == (True, ("m.api", "m.helper", "m.vuln"))
    assert got["m.helper"] == (True, ("m.helper", "m.vuln"))


def test_entry_points_are_deterministic():
    assert json.dumps(_entry_points()[:2]) == json.dumps(_entry_points()[:2])


def test_an_advisory_whose_release_cannot_be_fetched_tries_another():
    table = {"p": {"CVE-1": [{"qualname": "p.f", "source": "fix-commit", "confidence": "high"}]}}
    asked = []

    def release(dist, version):
        asked.append(version)

    stats = build.add_entry_points(table, {("p", "CVE-1"): {"1.0", "2.0rc1", "0.9"}}, release)
    # most shared first, then a final release over a pre-release, then the newest
    assert asked == ["1.0", "0.9", "2.0rc1"]
    assert stats["releases_unfetched"] == 3


def test_release_file_choice():
    def f(name, kind, size):
        return {
            "filename": name,
            "packagetype": kind,
            "size": size,
            "url": f"https://files.pythonhosted.org/packages/{name}",
            "digests": {"sha256": "0" * 64},
        }

    py2 = f("p-1.0-cp27-cp27m-win32.whl", "bdist_wheel", 10)
    py3 = f("p-1.0-cp38-cp38-win32.whl", "bdist_wheel", 30)
    sdist = f("p-1.0.tar.gz", "sdist", 20)
    huge = f("p-1.0-py3-none-any.whl", "bdist_wheel", build.MAX_RELEASE + 1)
    elsewhere = {**f("p-1.0-py3-none-any.whl", "bdist_wheel", 1), "url": "https://x.test/p.whl"}
    assert build.pick_release_file([py2, py3, sdist, huge, elsewhere]) == py3
    assert build.pick_release_file([py2, sdist]) == sdist
    assert build.pick_release_file([py2, huge]) is None


def test_release_archives_are_read_not_extracted(tmp_path):
    import io
    import stat
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("yaml/__init__.py", "x = 1\n")
        archive.writestr("../../evil.py", "y = 1\n")
        link = zipfile.ZipInfo("yaml/link.py")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, "/etc/passwd")
        archive.writestr("yaml/data.txt", "not python")
    members = build._members(buf.getvalue(), "p.whl")
    assert [m[0] for m in members] == ["../../evil.py", "yaml/__init__.py"]
    assert build.package_path("../../evil.py", "pyyaml") is None
    assert build.package_path("yaml/__init__.py", "pyyaml") == "yaml/__init__.py"
    assert build.package_path("PyYAML-5.3/lib3/yaml/loader.py", "pyyaml") == "yaml/loader.py"
    assert build.package_path("yaml/tests/test_x.py", "pyyaml") is None


def test_loader_returns_the_path_of_an_entry_point(tmp_path, monkeypatch):
    doc = {
        "header": {},
        "aliases": {},
        "symbols": {
            "pypi": {
                "pyyaml": {
                    "CVE-1": [
                        {"qualname": "yaml.load", "source": "fix-commit", "confidence": "low"},
                        {
                            "qualname": "yaml.safe_load",
                            "source": "callgraph",
                            "confidence": "low",
                            "via": ["yaml.load"],
                        },
                    ]
                }
            }
        },
    }
    path = tmp_path / "vuln_symbols.json"
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(vulndata, "_DATA", path)
    vulndata._load.cache_clear()
    try:
        assert vulndata.symbols("PyPI", "pyyaml", ["CVE-1"]) == [
            VulnSymbol("CVE-1", "yaml.load", "fix-commit", "low"),
            VulnSymbol("CVE-1", "yaml.safe_load", "callgraph", "low", ("yaml.load",)),
        ]
    finally:
        vulndata._load.cache_clear()


@needs_langserver
def test_an_advisory_whose_functions_a_release_lacks_is_retried_at_its_newest(tmp_path):
    """1.0, which both advisories affect, is analysed first; it lacks the function, so
    CVE-1 is tried again at 2.0, its newest affected release. CVE-2 has no other."""
    entry = {"qualname": _VULN, "source": "fix-commit", "confidence": "high"}
    table = {"fakevulnpkg": {"CVE-1": [dict(entry)], "CVE-2": [dict(entry)]}}
    versions = {("fakevulnpkg", "CVE-1"): {"1.0", "2.0"}, ("fakevulnpkg", "CVE-2"): {"1.0"}}
    asked = []

    def release(dist, version):
        asked.append(version)
        return _FIXTURES / "callgraph" if version == "2.0" else tmp_path

    stats = build.add_entry_points(table, versions, release)
    assert asked == ["1.0", "2.0"]
    assert len(table["fakevulnpkg"]["CVE-1"]) == 4
    assert table["fakevulnpkg"]["CVE-2"] == [entry]
    assert stats["advisories_symbols_absent"] == 1
