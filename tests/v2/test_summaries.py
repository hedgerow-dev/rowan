"""rowan2.summaries: which installed libraries reach a function of another package
(docs/v2/dep-summaries.md), on stub environments."""

import subprocess
import sys
from pathlib import Path

import pytest

from rowan2 import summaries
from rowan2.resolve_py import LangserverError, find_langserver


def _dist(site: Path, name: str, version: str, files: dict[str, str]) -> None:
    """An installed distribution: its files and a dist-info with METADATA and RECORD."""
    info = site / f"{name.replace('-', '_')}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    record = [f"{rel},," for rel in files] + [f"{info.name}/METADATA,,", f"{info.name}/RECORD,,"]
    (info / "RECORD").write_text("\n".join(record) + "\n")
    for rel, code in files.items():
        (site / rel).parent.mkdir(parents=True, exist_ok=True)
        (site / rel).write_text(code)


def _site(tmp_path: Path) -> Path:
    site = tmp_path / "site-packages"
    _dist(site, "vulnlib", "1.0", {"vulnlib/__init__.py": "def connect(h):\n    return h\n"})
    _dist(
        site,
        "Client-Lib",
        "2.0",
        {
            "clientlib/__init__.py": "from clientlib.api import get\n",
            "clientlib/api.py": "import vulnlib\n\n\ndef get(h):\n    return vulnlib.connect(h)\n",
        },
    )
    _dist(
        site,
        "lazy",
        "0.1",
        {"lazy.py": "def f():\n    import vulnlib.sub as s\n    return s\n"},
    )
    _dist(
        site,
        "plugin",
        "0.1",
        {"plugin/x.py": "import importlib\nm = importlib.import_module('vulnlib')\n"},
    )
    _dist(site, "other", "3.0", {"other/__init__.py": "import json  # not vulnlib's\n"})
    _dist(site, "vulnlibx", "1.0", {"vulnlibx/__init__.py": "import vulnlibx\n"})
    return site


def test_installed_libraries_are_read_from_their_records(tmp_path):
    libs = summaries.libraries([_site(tmp_path)])
    assert libs["clientlib"].version == "2.0"
    assert libs["clientlib"].tops == ("clientlib",)
    assert libs["lazy"].tops == ("lazy.py",)
    assert set(libs["clientlib"].files) == {"clientlib/__init__.py", "clientlib/api.py"}


def test_importers_are_found_by_their_imports(tmp_path):
    libs = summaries.libraries([_site(tmp_path)])
    got = {lib.name for lib in summaries.importers(libs, libs["vulnlib"])}
    # A module-level import, one inside a function, and import_module by name; a library
    # named like it (vulnlibx) or importing something else is not one.
    assert got == {"clientlib", "lazy", "plugin"}


def test_site_dirs_come_from_the_interpreter():
    sites = summaries.site_dirs(Path(sys.executable))
    assert sites and all(p.name in ("site-packages", "dist-packages") for p in sites)


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


needs_langserver = pytest.mark.skipif(not _have_langserver(), reason="no basedpyright-langserver")

CLIENT_API = """import vulnlib


class Backend:
    def open(self, host):
        return vulnlib.connect(host)


class Client:
    def __init__(self):
        self.backend = Backend()

    def get(self, host):
        return self._send(host)

    def _send(self, host):
        return self.backend.open(host)

    def ping(self):
        return "pong"


def dynamic(name, host):
    return getattr(vulnlib, name)(host)
"""


def _venv(tmp_path: Path, extra: dict | None = None) -> tuple[Path, Path]:
    env = tmp_path / "env"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(env)], check=True)
    (site,) = (env / "lib").glob("python*/site-packages")
    _dist(site, "vulnlib", "1.0", {"vulnlib/__init__.py": "def connect(h):\n    return h\n"})
    _dist(site, "clientlib", "2.0", {"clientlib/__init__.py": "", "clientlib/api.py": CLIENT_API})
    for name, files in (extra or {}).items():
        _dist(site, name, "1.0", files)
    return env / "bin" / "python", site


@needs_langserver
def test_a_library_summary_is_its_functions_that_reach_the_target(tmp_path):
    python, site = _venv(tmp_path)
    libs = summaries.libraries([site])
    got = summaries.summarize(libs["clientlib"], {"vulnlib.connect": True}, python)
    assert got.complete
    assert got.entries == {
        "clientlib.api.Backend.open": (True, ("clientlib.api.Backend.open", "vulnlib.connect")),
        "clientlib.api.Client._send": (
            True,
            ("clientlib.api.Client._send", "clientlib.api.Backend.open", "vulnlib.connect"),
        ),
        "clientlib.api.Client.get": (
            True,
            (
                "clientlib.api.Client.get",
                "clientlib.api.Client._send",
                "clientlib.api.Backend.open",
                "vulnlib.connect",
            ),
        ),
    }


@needs_langserver
def test_an_unresolved_call_by_the_targets_name_leaves_a_summary_incomplete(tmp_path):
    lazy = {"lazylib/__init__.py": "import vulnlib\n\n\ndef go(m, h):\n    return m.connect(h)\n"}
    python, site = _venv(tmp_path, {"lazylib": lazy})
    libs = summaries.libraries([site])
    got = summaries.summarize(libs["lazylib"], {"vulnlib.connect": True}, python)
    assert got.entries == {} and not got.complete


APP_LIB = """from clientlib.api import Client


def fetch(host):
    return Client().get(host)


def idle():
    return Client().ping()
"""


@needs_langserver
def test_reach_follows_libraries_up_to_the_ones_that_import_them(tmp_path):
    python, site = _venv(tmp_path, {"applib": {"applib/__init__.py": APP_LIB}})
    libs = summaries.libraries([site])
    found, complete = summaries.reach(libs, "vulnlib", {"vulnlib.connect": True}, python)
    assert complete
    assert found["applib.fetch"][1] == (
        "applib.fetch",
        "clientlib.api.Client.get",
        "clientlib.api.Client._send",
        "clientlib.api.Backend.open",
        "vulnlib.connect",
    )
    assert "applib.idle" not in found and "clientlib.api.Client.ping" not in found


@needs_langserver
def test_reach_is_incomplete_when_the_package_is_not_installed_or_past_the_bounds(
    tmp_path, monkeypatch
):
    python, site = _venv(tmp_path, {"applib": {"applib/__init__.py": APP_LIB}})
    libs = summaries.libraries([site])
    assert summaries.reach(libs, "missing", {"missing.f": True}, python) == ({}, False)
    monkeypatch.setattr(summaries, "LEVELS", 1)
    found, complete = summaries.reach(libs, "vulnlib", {"vulnlib.connect": True}, python)
    assert "clientlib.api.Client.get" in found and not complete  # applib is past LEVELS


@needs_langserver
def test_summaries_are_cached_per_library_version_and_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "cache"))
    python, site = _venv(tmp_path, {"applib": {"applib/__init__.py": APP_LIB}})
    libs = summaries.libraries([site])
    computed = []
    real = summaries._summarize

    def counting(*args):
        computed.append(args[0].name)
        return real(*args)

    monkeypatch.setattr(summaries, "_summarize", counting)
    first = summaries.reach(libs, "vulnlib", {"vulnlib.connect": True}, python)
    assert sorted(computed) == ["applib", "clientlib"]
    computed.clear()
    assert summaries.reach(libs, "vulnlib", {"vulnlib.connect": True}, python) == first
    assert computed == []
    # Another version of anything installed is another environment: computed again.
    _dist(site, "newlib", "1.0", {"newlib/__init__.py": ""})
    summaries.reach(summaries.libraries([site]), "vulnlib", {"vulnlib.connect": True}, python)
    assert sorted(computed) == ["applib", "clientlib"]


def test_a_library_whose_files_never_name_a_target_needs_no_resolver(tmp_path, monkeypatch):
    # Imports vulnlib but never writes `connect`: no call can resolve to it.
    quiet = {"quietlib/__init__.py": "import vulnlib\n\n\ndef ping():\n    return vulnlib\n"}
    python, site = _venv(tmp_path, {"quietlib": quiet})
    libs = summaries.libraries([site])

    def no_resolver(*args, **kwargs):
        raise AssertionError("the resolver was started")

    monkeypatch.setattr(summaries, "Resolver", no_resolver)
    assert summaries.summarize(libs["quietlib"], {"vulnlib.connect": True}, python) == (
        summaries.Summary({}, True)
    )


@needs_langserver
def test_a_summary_budget_cuts_the_walk_the_same_way_cold_or_warm(tmp_path, monkeypatch):
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "cache"))
    python, site = _venv(tmp_path, {"applib": {"applib/__init__.py": APP_LIB}})
    libs = summaries.libraries([site])
    runs = []
    for _ in range(2):  # cold, then warm from the cache
        budget = summaries.Budget(1)
        runs.append(
            (
                summaries.reach(libs, "vulnlib", {"vulnlib.connect": True}, python, budget=budget),
                budget.cut,
            )
        )
    (found, complete), cut = runs[0]
    assert runs[1] == runs[0]  # a cached summary spends the budget too
    assert "clientlib.api.Client.get" in found and "applib.fetch" not in found
    assert not complete and cut


@needs_langserver
def test_a_summary_that_needs_no_resolver_takes_no_budget(tmp_path):
    quiet = {"quietlib/__init__.py": "import vulnlib\n\n\ndef ping():\n    return vulnlib\n"}
    python, site = _venv(tmp_path, {"quietlib": quiet})
    libs = summaries.libraries([site])
    del libs["clientlib"]  # only quietlib imports vulnlib, and never names connect
    budget = summaries.Budget(0)
    found, complete = summaries.reach(
        libs, "vulnlib", {"vulnlib.connect": True}, python, budget=budget
    )
    assert (found, complete, budget.cut) == ({}, True, False)
    assert summaries.needs_resolver(
        summaries.libraries([site])["clientlib"], {"vulnlib.connect": True}
    )


@needs_langserver
def test_each_library_is_read_for_its_imports_once(tmp_path, monkeypatch):
    _, site = _venv(tmp_path, {"applib": {"applib/__init__.py": APP_LIB}})
    libs = summaries.libraries([site])
    summaries._ROOTS.clear()
    reads = []
    real = summaries.opengrep.read_source

    def counting(path, root=None):
        reads.append(str(path))
        return real(path, root)

    monkeypatch.setattr(summaries.opengrep, "read_source", counting)
    index = summaries.import_index(libs)
    for _ in range(3):  # three advisories of other packages asking about these libraries
        summaries.cost(libs, "vulnlib", {"vulnlib.connect": True}, index)
    once = len({str(site / rel) for lib in libs.values() for rel in lib.files})
    # The index reads every file once; each cost check reads only clientlib/api.py.
    assert len(reads) == once + 3
