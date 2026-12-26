"""rowan2.resolve_py: Pyright-backed call edges, checked against hand-verified cases.

`hard/` is spike 1a's 36 hand-checked edges (expected.json); the other roots come from
benchmark/ground_truth/cross_file, plus `import_fallback/` for the name-match path.
Run with ROWAN2_PYRIGHT pointing at a basedpyright-langserver; without one, everything skips.
"""

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from rowan2 import opengrep, resolve_py
from rowan2.resolve_py import CallEdge, LangserverError, find_langserver, resolve_calls

FIXTURES = Path(__file__).parent / "fixtures" / "resolve"


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


needs_langserver = pytest.mark.skipif(
    not _have_langserver(), reason="no basedpyright-langserver (set ROWAN2_PYRIGHT)"
)

_cache: dict[str, list[CallEdge]] = {}


def edges(case: str) -> list[CallEdge]:
    if case not in _cache:
        _cache[case] = resolve_calls(FIXTURES / case)
    return _cache[case]


def repo_edges(case: str) -> set[tuple]:
    return {(e.file, e.line, e.callee, e.how) for e in edges(case) if e.callee_file}


def at(case: str, file: str, line: int) -> list[CallEdge]:
    return [e for e in edges(case) if (e.file, e.line) == (file, line)]


@needs_langserver
def test_hard_cases_exact():
    hand = json.loads((FIXTURES / "hard" / "expected.json").read_text())
    expected = {(f, line, callee, "type-resolved") for f, line, _name, callee in hand}
    # Constructor calls on a class without its own __init__ land on the class itself.
    for f, line in [("app.py", 32), ("app.py", 33), ("app.py", 45), ("runner.py", 61),
                    ("runner.py", 65), ("runner.py", 69), ("svc.py", 13), ("svc.py", 14),
                    ("svc.py", 17)]:  # fmt: skip
        expected.add((f, line, "runner.Runner", "type-resolved"))
    assert repo_edges("hard") == expected


@needs_langserver
def test_constructor_maps_to_init():
    (edge,) = at("hard", "app.py", 55)
    assert edge == CallEdge(
        "app.h_svc", "app.py", 55, 8, "svc.Svc.__init__", "svc.py", 12, "type-resolved"
    )
    (edge,) = at("constructor_edge_into_init", "a.py", 7)
    assert (edge.callee, edge.callee_file, edge.callee_line) == ("job.Job.__init__", "job.py", 5)


@needs_langserver
def test_alias_is_followed():
    (edge,) = at("hard", "app.py", 51)  # fn = run_it; fn(q)
    assert (edge.caller, edge.callee, edge.callee_line, edge.how) == (
        "app.h_callback",
        "runner.run_it",
        51,
        "type-resolved",
    )


@needs_langserver
def test_import_error_fallback_is_name_match():
    got = {(e.line, e.callee, e.callee_file, e.callee_line, e.how)
           for e in edges("import_fallback") if e.file == "app.py"}  # fmt: skip
    assert (7, "pkg.base.Client.__init__", "pkg/base.py", 5, "name-match") in got
    assert (8, "pkg.helper", "pkg/__init__.py", 11, "name-match") in got
    # httpx's Request is a library class (or unknown), never the repo's models.Request.
    (request,) = at("import_fallback", "app.py", 9)
    assert request.callee_file is None and request.how != "name-match"


@needs_langserver
def test_library_targets_keep_qualified_name():
    (edge,) = at("hard", "runner.py", 16)
    assert (edge.callee, edge.callee_file, edge.how) == ("subprocess.run", None, "type-resolved")
    # `return open(q).read()`: the builtin open, not the same-file Store.open
    opened = [e for e in at("neg_builtin_call_same_named_method", "a.py", 12) if e.col == 11]
    assert [(e.callee, e.callee_file) for e in opened] == [("builtins.open", None)]


@needs_langserver
def test_benchmark_cases():
    assert repo_edges("dotted_import") == {("a.py", 7, "pkg.impl.run_it", "type-resolved")}
    assert repo_edges("neg_builtin_call_same_named_method") == {
        ("a.py", 7, "c.run_it", "type-resolved")
    }
    assert repo_edges("neg_constructor_name_collision") == set()


@needs_langserver
def test_union_receiver_gets_an_edge_per_target():
    assert repo_edges("union") == {
        ("app.py", 15, "app.Safe.run", "type-resolved"),
        ("app.py", 15, "app.Shell.run", "type-resolved"),
    }


@needs_langserver
def test_call_on_a_base_method_reaches_subclass_overrides():
    fetch, shell, logged = "base.Fetcher.fetch", "impl.ShellFetcher.fetch", "impl.LoggedShell.fetch"
    assert repo_edges("overrides") == {
        # self.fetch in Fetcher, and f: Fetcher: every override may run. Plain and
        # Batch do not override, so they add nothing.
        ("base.py", 6, fetch, "type-resolved"),
        ("base.py", 6, shell, "override"),
        ("base.py", 6, logged, "override"),
        ("app.py", 6, fetch, "type-resolved"),
        ("app.py", 6, shell, "override"),
        ("app.py", 6, logged, "override"),
        # s: ShellFetcher: only overrides below ShellFetcher
        ("app.py", 10, shell, "type-resolved"),
        ("app.py", 10, logged, "override"),
        # Fetcher.fetch(s, u) and super().fetch(url) name the method that runs
        ("app.py", 14, fetch, "type-resolved"),
        ("impl.py", 14, shell, "type-resolved"),
        # self in Batch, whose subclasses (none) are all that can differ
        ("impl.py", 19, fetch, "type-resolved"),
        # a class with no subclass
        ("app.py", 18, "base.Lone.run", "type-resolved"),
    }


@needs_langserver
def test_every_override_gets_its_edge_and_none_is_a_bound():
    # The walk bounds a call with many (crossfile.MAX_TARGETS); the resolver drops none,
    # so the walk can still go back from a sink in any one of them to the call.
    resolver = resolve_py.Resolver(FIXTURES / "overrides", cache=False)
    try:
        got = resolver.calls_in({("app.py", "app.use"), ("app.py", "app.use_shell")})
    finally:
        resolver.close()
    assert {(e.line, e.callee, e.how) for e in got} == {
        (6, "base.Fetcher.fetch", "type-resolved"),
        (6, "impl.ShellFetcher.fetch", "override"),
        (6, "impl.LoggedShell.fetch", "override"),
        (10, "impl.ShellFetcher.fetch", "type-resolved"),
        (10, "impl.LoggedShell.fetch", "override"),
    }
    assert resolver.bounded() == 0


@needs_langserver
def test_enclosing_call_answer_is_dropped():
    # Asked at `model_dump` (no definition), basedpyright answers with `log_event`.
    got = [(e.col, e.callee, e.how) for e in at("enclosing_call", "app.py", 8)]
    assert got == [(4, "tracing.log_event", "type-resolved"), (51, None, "unresolved")]


@needs_langserver
def test_enclosing_call_answer_is_dropped_when_an_import_shares_its_name():
    # Asked at `get`, basedpyright answers with Client.request, the enclosing call;
    # `request` is also the flask import the receiver starts from, not a name for get.
    got = [(e.col, e.callee) for e in at("enclosing_import_name", "app.py", 7)]
    assert [g for g in got if g[1] == "client.Client.request"] == [(13, "client.Client.request")]


@needs_langserver
def test_unresolvable_calls_stay_unresolved():
    (edge,) = at("hard", "runner.py", 40)  # fn(*a, **k) on a parameter
    assert (edge.caller, edge.callee, edge.how) == ("runner.traced.inner", None, "unresolved")


@needs_langserver
def test_deterministic():
    first = edges("hard")
    assert resolve_calls(FIXTURES / "hard") == first
    assert first == sorted(first, key=lambda e: (e.file, e.line, e.col))


def test_missing_langserver_is_a_clear_error(monkeypatch, tmp_path):
    monkeypatch.setenv("ROWAN2_PYRIGHT", str(tmp_path / "nope"))
    with pytest.raises(LangserverError, match="ROWAN2_PYRIGHT"):
        resolve_calls(tmp_path)


# ── Failure handling, against a fake langserver ───────────────────────────

FAKE_SERVER = """\
import json
import sys

MODE = {mode!r}
inp, out = sys.stdin.buffer, sys.stdout.buffer


def read():
    length = 0
    while line := inp.readline().strip():
        key, _, value = line.partition(b":")
        if key.lower() == b"content-length":
            length = int(value)
    if not length:
        sys.exit(0)
    return json.loads(inp.read(length))


def send(msg):
    body = json.dumps(msg).encode()
    out.write(b"Content-Length: %d\\r\\n\\r\\n" % len(body) + body)
    out.flush()


while True:
    msg = read()
    method = msg.get("method")
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"capabilities": {{}}}}}})
    elif method == "initialized" and MODE == "flood":
        # Many requests of its own, written without reading stdin in between.
        for i in range(5000):
            item = {{"section": "python"}}
            params = {{"items": [item]}}
            send({{"jsonrpc": "2.0", "id": i, "method": "workspace/configuration", "params": params}})
    elif method == "exit":
        sys.exit(0)
    elif method and "id" in msg and MODE != "silent":
        bad = MODE == "malformed" and method == "textDocument/definition"
        send({{"jsonrpc": "2.0", "id": msg["id"], "result": [{{"bad": 1}}] if bad else None}})
"""


def _fake_langserver(monkeypatch, tmp_path: Path, mode: str) -> Path:
    exe = tmp_path / "fake-langserver"
    exe.write_text(f"#!{sys.executable}\n" + FAKE_SERVER.format(mode=mode), encoding="utf-8")
    exe.chmod(0o755)
    monkeypatch.setenv("ROWAN2_PYRIGHT", str(exe))
    repo = tmp_path / "repo"
    repo.mkdir()
    # Large enough that its didOpen does not fit in a pipe buffer.
    (repo / "a.py").write_text("def f():\n    g()\n" + "# pad\n" * 50_000, encoding="utf-8")
    return repo


def _resolve_within(repo: Path, seconds: float):
    """resolve_calls(repo)'s result or exception; fails the test if it hangs."""
    box: list = []

    def run():
        try:
            box.append(resolve_calls(repo))
        except Exception as exc:  # handed back to the test
            box.append(exc)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    assert not t.is_alive(), f"resolve_calls still running after {seconds}s"
    return box[0]


def test_server_that_stops_answering_is_an_error(monkeypatch, tmp_path):
    repo = _fake_langserver(monkeypatch, tmp_path, "silent")
    monkeypatch.setattr(resolve_py, "STALL_SECONDS", 1, raising=False)
    got = _resolve_within(repo, 20)
    assert isinstance(got, LangserverError), got


def test_server_requests_during_a_large_write_do_not_deadlock(monkeypatch, tmp_path):
    repo = _fake_langserver(monkeypatch, tmp_path, "flood")
    got = _resolve_within(repo, 60)
    assert [(e.caller, e.how) for e in got] == [("a.f", "unresolved")]


def test_malformed_answer_is_a_langserver_error(monkeypatch, tmp_path):
    repo = _fake_langserver(monkeypatch, tmp_path, "malformed")
    assert isinstance(_resolve_within(repo, 20), LangserverError)


def test_unrunnable_langserver_is_a_langserver_error(monkeypatch, tmp_path):
    exe = tmp_path / "not-a-program"
    exe.write_bytes(b"\x00\x01\x02 not an executable format")
    exe.chmod(0o755)
    monkeypatch.setenv("ROWAN2_PYRIGHT", str(exe))
    (tmp_path / "a.py").write_text("def f():\n    g()\n", encoding="utf-8")
    with pytest.raises(LangserverError):
        resolve_calls(tmp_path)


def test_resolver_indexes_the_same_files_as_the_in_file_scan(tmp_path):
    for rel in ["app.py", "pkg/build/b.py", "build/lib/x.py", "env/pyvenv.cfg", "env/lib/y.py",
                "venv2/pyvenv.cfg", "venv2/z.py", "node_modules/n.py"]:  # fmt: skip
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x = 1\n", encoding="utf-8")
    got = [p.relative_to(tmp_path).as_posix() for p in resolve_py._py_files(tmp_path)]
    assert sorted(got) == opengrep.discover(tmp_path, {"python"})[1]


@needs_langserver
def test_a_repo_venv_interpreter_is_never_run(tmp_path):
    """Left to itself the server runs the scanned repo's .venv/bin/python to find
    its search paths, which would execute the repo's own code."""
    repo = tmp_path / "repo"
    (repo / ".venv" / "bin").mkdir(parents=True)
    (repo / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    marker = tmp_path / "ran"
    fake = repo / ".venv" / "bin" / "python"
    fake.write_text(f'#!/bin/sh\ntouch "{marker}"\nexec /usr/bin/python3 "$@"\n')
    fake.chmod(0o755)
    (repo / ".venv" / "bin" / "python3").symlink_to("python")
    (repo / "app.py").write_text("def f(x):\n    return g(x)\n\n\ndef g(y):\n    return y\n")
    resolve_calls(repo)
    assert not marker.exists()


# ── Persistent cache ──────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _cache_dir(monkeypatch, tmp_path_factory):
    """Every test caches into its own directory, never the user's cache."""
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path_factory.mktemp("cache")))


def _dump(got: list[CallEdge]) -> str:
    return json.dumps([list(e.__dict__.values()) for e in got])


class _Spy:
    """Counts langserver starts and records which files had definitions asked."""

    def __init__(self, monkeypatch):
        self.starts = 0
        self.asked: set[str] = set()
        real, spy = resolve_py._Lsp, self

        class Lsp(real):
            def __init__(self, *a, **k):
                spy.starts += 1
                super().__init__(*a, **k)

            def definitions(self, queries):
                spy.asked |= {p.name for p, _, _ in queries}
                return super().definitions(queries)

        monkeypatch.setattr(resolve_py, "_Lsp", Lsp)

    def reset(self):
        self.starts, self.asked = 0, set()


def _cache_repo(monkeypatch, tmp_path: Path) -> Path:
    """A fake langserver the cache accepts, and a repo: top imports mid imports base."""
    exe = tmp_path / "fake-langserver"
    exe.write_text(f"#!{sys.executable}\n" + FAKE_SERVER.format(mode="ok"), encoding="utf-8")
    exe.chmod(0o755)
    monkeypatch.setenv("ROWAN2_PYRIGHT", str(exe))
    monkeypatch.setattr(resolve_py, "_pyright_version", lambda exe: "fake 1.0")
    repo = tmp_path / "repo"
    files = {
        "base.py": "def helper():\n    return int(1)\n",
        "mid.py": "from base import helper\n\n\ndef f():\n    return helper()\n",
        "top.py": "import mid\n\n\ndef g():\n    return mid.f()\n",
        "lone.py": "def h():\n    return len([])\n",
        "pkg/__init__.py": "",
        "pkg/rel.py": "from . import sib\n\n\ndef r():\n    sib.s()\n",
        "pkg/sib.py": "def s():\n    print(1)\n",
    }
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    return repo


def test_unchanged_repo_starts_no_langserver(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    spy = _Spy(monkeypatch)
    first = resolve_calls(repo)
    assert spy.starts == 1
    spy.reset()
    assert _dump(resolve_calls(repo)) == _dump(first)
    assert spy.starts == 0
    assert _dump(resolve_calls(repo, cache=False)) == _dump(first)


def test_changed_file_invalidates_it_and_its_importers(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    spy = _Spy(monkeypatch)
    resolve_calls(repo)
    (repo / "base.py").write_text("def helper():\n    return hex(2)\n", encoding="utf-8")
    spy.reset()
    got = resolve_calls(repo)
    assert spy.asked == {"base.py", "mid.py", "top.py"}  # lone.py and pkg/ reuse the cache
    assert _dump(got) == _dump(resolve_calls(repo, cache=False))
    # a relative import is followed too; a removed file invalidates its importers
    (repo / "pkg" / "sib.py").unlink()
    spy.reset()
    got = resolve_calls(repo)
    assert spy.asked == {"rel.py"}
    assert _dump(got) == _dump(resolve_calls(repo, cache=False))


def test_added_file_invalidates_files_whose_import_it_satisfies(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    (repo / "late.py").write_text("from extra import x\n\n\ndef k():\n    x()\n", encoding="utf-8")
    spy = _Spy(monkeypatch)
    resolve_calls(repo)
    (repo / "extra.py").write_text("def x():\n    pass\n", encoding="utf-8")
    spy.reset()
    resolve_calls(repo)
    assert spy.asked == {"late.py"}  # extra.py has no calls of its own


def _fake_python(path: Path, version: str) -> Path:
    path.write_text(f'#!/bin/sh\necho \'["{version}", "/x", []]\'\n', encoding="utf-8")
    path.chmod(0o755)
    return path


def test_interpreter_or_langserver_change_is_a_miss(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    spy = _Spy(monkeypatch)
    python = _fake_python(tmp_path / "python", "3.99.0")
    resolve_calls(repo, python)
    resolve_calls(repo, python)
    assert spy.starts == 1
    _fake_python(python, "3.99.1")  # same path, new version
    resolve_calls(repo, python)
    assert spy.starts == 2
    resolve_calls(repo, _fake_python(tmp_path / "python2", "3.99.1"))  # new path
    assert spy.starts == 3
    monkeypatch.setattr(resolve_py, "_pyright_version", lambda exe: "fake 2.0")
    resolve_calls(repo, python)
    assert spy.starts == 4


def test_corrupt_cache_is_a_miss(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    spy = _Spy(monkeypatch)
    first = resolve_calls(repo)
    (store,) = Path(resolve_py._cache_dir()).iterdir()
    good = store.read_text(encoding="utf-8")
    data = json.loads(good)
    bad_edge = json.loads(good)
    bad_edge["files"]["mid.py"][0][5] = "../../etc/passwd"  # callee_file outside the repo
    bad = ["{not json", "[]", json.dumps({**data, "files": 3}), json.dumps(bad_edge)]
    for raw in [b"\xff\xfe not utf-8", *(text.encode() for text in bad)]:
        store.write_bytes(raw)
        spy.reset()
        assert _dump(resolve_calls(repo)) == _dump(first)
        assert spy.starts == 1
    spy.reset()
    resolve_calls(repo)  # the miss rewrote a good cache
    assert spy.starts == 0


def test_cache_dir_is_never_inside_the_scanned_root(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(repo / ".rowan-cache"))
    before = sorted(p for p in repo.rglob("*"))
    spy = _Spy(monkeypatch)
    resolve_calls(repo)
    resolve_calls(repo)
    assert spy.starts == 2  # no cache, so no hit
    assert sorted(p for p in repo.rglob("*")) == before
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(repo))
    resolve_calls(repo)
    assert sorted(p for p in repo.rglob("*")) == before


def test_default_cache_dir(monkeypatch, tmp_path):
    monkeypatch.delenv("ROWAN2_CACHE_DIR")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    got = resolve_py._cache_dir()
    if sys.platform == "darwin":
        assert got == Path.home() / "Library" / "Caches" / "rowan2"
    else:
        assert got == tmp_path / "xdg" / "rowan2"


@needs_langserver
def test_cached_edges_are_identical_with_pyright(monkeypatch, tmp_path):
    import shutil

    repo = tmp_path / "hard"
    shutil.copytree(FIXTURES / "hard", repo)
    spy = _Spy(monkeypatch)
    cold = resolve_calls(repo)
    assert _dump(cold) == _dump(resolve_calls(repo, cache=False))
    spy.reset()
    assert _dump(resolve_calls(repo)) == _dump(cold)
    assert spy.starts == 0
    impl = repo / "pkg" / "impl.py"
    impl.write_text(impl.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    spy.reset()
    partial = resolve_calls(repo)
    assert "runner.py" not in spy.asked and "impl.py" in spy.asked
    assert _dump(partial) == _dump(resolve_calls(repo, cache=False))


def test_langserver_is_found_next_to_the_interpreter_without_path(monkeypatch):
    """A pipx or uv tool install does not put its scripts folder on PATH."""
    monkeypatch.delenv("ROWAN2_PYRIGHT", raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert find_langserver().name == "basedpyright-langserver"


# ---------------------------------------------------------------------------
# Resolution on demand
# ---------------------------------------------------------------------------

CASES = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())


def _sorted(got: list[CallEdge]) -> list[CallEdge]:
    return sorted(got, key=resolve_py._order)


@needs_langserver
@pytest.mark.parametrize("case", CASES)
def test_calls_asked_on_demand_get_the_edges_of_a_whole_run(case):
    """calls_to finds every call into a function a whole run finds, through
    constructors, aliases and renamed imports; calls_in every call made in one."""
    whole = edges(case)
    resolver = resolve_py.Resolver(FIXTURES / case, cache=False)
    try:
        for func in sorted({(e.callee_file, e.callee) for e in whole if e.callee_file}):
            want = [e for e in whole if (e.callee_file, e.callee) == func]
            assert _sorted(resolver.calls_to({func})) == want, func
        for func in sorted({(e.file, e.caller) for e in whole}):
            want = [e for e in whole if (e.file, e.caller) == func]
            assert _sorted(resolver.calls_in({func})) == want, func
    finally:
        resolver.close()
    assert resolver.edges() == whole
    assert resolver.unresolved() == 0


def test_demand_counts_only_calls_asked_and_not_resolved(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    resolver = resolve_py.Resolver(repo, cache=False)
    got = resolver.calls_in({("mid.py", "mid.f")})
    assert [(e.callee, e.how) for e in got] == [("base.helper", "name-match")]
    # Calls never asked about are on no path a walk follows: no gap.
    assert (resolver.unresolved(), resolver.bounded()) == (0, 0)
    # Past SITE_LIMIT nothing more is asked; what was asked counts, as a bound too.
    monkeypatch.setattr(resolve_py, "SITE_LIMIT", 2)
    got = resolver.calls_in({("top.py", "top.g"), ("lone.py", "lone.h")})
    assert [e.file for e in got] == ["lone.py"]
    assert (resolver.unresolved(), resolver.bounded()) == (1, 1)
    resolver.close()


def test_demand_counts_calls_the_server_failed_on(monkeypatch, tmp_path):
    repo = _fake_langserver(monkeypatch, tmp_path, "malformed")
    resolver = resolve_py.Resolver(repo, cache=False)
    with pytest.raises(LangserverError):
        resolver.calls_in({("a.py", "a.f")})
    assert (resolver.unresolved(), resolver.bounded()) == (1, 0)
    resolver.close()


def test_demand_reuses_and_extends_the_cache(monkeypatch, tmp_path):
    repo = _cache_repo(monkeypatch, tmp_path)
    spy = _Spy(monkeypatch)
    whole = resolve_calls(repo)  # every file cached whole
    first = resolve_py.Resolver(repo)
    assert _dump(first.calls_in({("mid.py", "mid.f")})) == _dump(
        [e for e in whole if e.file == "mid.py"]
    )
    first.close()
    assert spy.starts == 1  # only the whole run's
    # A changed file is asked again; the part resolved on demand is saved and reused.
    (repo / "base.py").write_text("def helper():\n    return hex(2)\n", encoding="utf-8")
    spy.reset()
    second = resolve_py.Resolver(repo)
    second.calls_in({("top.py", "top.g")})
    second.close()
    assert spy.asked == {"top.py"}
    spy.reset()
    third = resolve_py.Resolver(repo)
    third.calls_in({("top.py", "top.g"), ("lone.py", "lone.h")})
    third.close()
    assert spy.starts == 0
    # A whole run after a run on demand resolves what the cache does not hold whole.
    spy.reset()
    got = resolve_calls(repo)
    assert spy.asked == {"base.py", "mid.py", "top.py"}
    assert _dump(got) == _dump(resolve_calls(repo, cache=False))


def test_demand_on_an_unchanged_repo_starts_no_langserver(monkeypatch, tmp_path):
    # An unparsable file's imports are unknown, so a change anywhere makes its importers
    # ask again; with nothing changed nothing is asked.
    repo = _cache_repo(monkeypatch, tmp_path)
    (repo / "bad.py").write_text("def (:\n", encoding="utf-8")
    (repo / "top.py").write_text("import bad\nimport mid\n\n\ndef g():\n    return mid.f()\n")
    spy = _Spy(monkeypatch)
    first = resolve_py.Resolver(repo)
    got = _dump(first.calls_in({("top.py", "top.g")}))
    first.close()
    assert spy.starts == 1
    spy.reset()
    second = resolve_py.Resolver(repo)
    assert _dump(second.calls_in({("top.py", "top.g")})) == got
    second.close()
    assert spy.starts == 0
    (repo / "lone.py").write_text("def h():\n    return len([1])\n", encoding="utf-8")
    third = resolve_py.Resolver(repo)
    third.calls_in({("top.py", "top.g")})
    third.close()
    assert spy.asked == {"top.py"}


def test_cache_tree_never_reads_a_symlink_or_fifo(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "zero.py").symlink_to("/dev/zero")  # reading it would never end
    (tmp_path / "zero.pyi").symlink_to("/dev/zero")
    os.mkfifo(tmp_path / "pipe.py")  # opening it would block
    assert list(resolve_py._tree(tmp_path)) == ["app.py"]


def test_deeply_nested_files_are_left_unparsed_not_a_crash(tmp_path):
    (tmp_path / "app.py").write_text("def f():\n    return g()\n", encoding="utf-8")
    deep = "x = " + " + ".join(["1"] * 120_000) + "\n"  # ast.parse: RecursionError
    (tmp_path / "deep.py").write_text(deep, encoding="utf-8")
    # Parses, but a recursive visitor would pass Python's recursion limit.
    chain = "def h():\n    return f()" + "()" * 400 + "\n"
    (tmp_path / "chain.py").write_text(chain, encoding="utf-8")
    repo = resolve_py._Repo(tmp_path)
    assert repo.files[tmp_path / "deep.py"].tree is None
    assert [s.src.path.name for s in repo.sites] == ["app.py"]


def test_the_cache_key_hashes_an_oversized_file_without_holding_it_whole(tmp_path, monkeypatch):
    # Every importable .py file is in the key, one of any size too: read in chunks.
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "big.py").write_text("x = 1\n" * 200_000)
    real = Path.read_bytes

    def read_bytes(self):
        assert self.stat().st_size <= opengrep.MAX_TARGET_BYTES, f"read {self.name} whole"
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    first = resolve_py._tree(tmp_path)
    (tmp_path / "big.py").write_text("x = 2\n" * 200_000)
    assert resolve_py._tree(tmp_path)["big.py"] != first["big.py"]
    assert resolve_py._tree(tmp_path)["ok.py"] == first["ok.py"]


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs file modes")
def test_an_unreadable_directory_does_not_stop_the_cache_tree(tmp_path):
    # Path.exists raises on a directory it may not search.
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        assert list(resolve_py._tree(tmp_path)) == ["a.py"]
    finally:
        locked.chmod(0o755)


_TOOLS = (
    "import os\n\n"
    "def calc(expr):\n"
    "    return str(eval(expr))\n\n"
    "def shell(cmd):\n"
    "    return os.popen(cmd).read()\n\n"
    'TOOLS = {"calc": calc, "shell": shell}\n'
    'LIMITS = {"calc": 3, "shell": 5}\n'
)


@needs_langserver
def test_a_call_through_a_dispatch_table_reaches_every_function_in_it(tmp_path):
    (tmp_path / "tools.py").write_text(_TOOLS, encoding="utf-8")
    (tmp_path / "agent.py").write_text(
        "import tools\n"
        "from tools import LIMITS, TOOLS\n\n"
        "def by_index(name, args):\n"
        "    return TOOLS[name](**args)\n\n"
        "def by_get(name, args):\n"
        "    return TOOLS.get(name)(**args)\n\n"
        "def by_local(name, args):\n"
        "    fn = tools.TOOLS.get(name)\n"
        "    return fn(**args)\n\n"
        "def not_a_table(name):\n"
        "    return LIMITS[name]()\n",
        encoding="utf-8",
    )
    found = {
        (e.file, e.line, e.callee, e.how)
        for e in resolve_calls(tmp_path, cache=False)
        if e.how == "dispatch"
    }
    assert found == {
        (f, line, callee, "dispatch")
        for f, line in (("agent.py", 5), ("agent.py", 8), ("agent.py", 12))
        for callee in ("tools.calc", "tools.shell")
    }


@needs_langserver
def test_a_registering_decorator_in_another_module_fills_the_table(tmp_path):
    """A job queue's handler table: HANDLERS starts empty
    and `@handles(kind)` in other modules stores each handler into it."""
    (tmp_path / "worker.py").write_text(
        "HANDLERS = {}\n\n"
        "def handles(kind):\n"
        "    def register(fn):\n"
        "        HANDLERS[kind] = fn\n"
        "        return fn\n"
        "    return register\n\n"
        "def drain(kind, payload):\n"
        "    handler = HANDLERS.get(kind)\n"
        "    return handler(payload)\n\n"
        "def plain(fn):\n"
        "    return fn\n\n"
        "MEMO = {}\n\n"
        "def memo(fn):\n"
        "    def wrapper(*args):\n"
        "        MEMO[args] = result = fn(*args)\n"
        "        return result\n"
        "    return wrapper\n",
        encoding="utf-8",
    )
    (tmp_path / "jobs.py").write_text(
        "import pickle\n"
        "from worker import handles, plain\n\n"
        '@handles("call")\n'
        "def run_call(payload):\n"
        "    return pickle.loads(payload)\n\n"
        "@plain\n"
        "def not_registered(payload):\n"
        "    return payload\n\n"
        "from worker import memo\n\n"
        "@memo\n"
        "def memoized(payload):\n"
        "    return payload\n",
        encoding="utf-8",
    )
    found = {
        (e.file, e.line, e.callee)
        for e in resolve_calls(tmp_path, cache=False)
        if e.how == "dispatch"
    }
    assert found == {("worker.py", 11, "jobs.run_call")}


@needs_langserver
def test_a_new_registration_invalidates_the_table_module(tmp_path):
    """worker.py does not import jobs.py, yet its edges change when jobs.py starts
    registering a handler into worker.HANDLERS."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "worker.py").write_text(
        "HANDLERS = {}\n\n"
        "def handles(kind):\n"
        "    def register(fn):\n"
        "        HANDLERS[kind] = fn\n"
        "        return fn\n"
        "    return register\n\n"
        "def drain(kind, payload):\n"
        "    return HANDLERS[kind](payload)\n",
        encoding="utf-8",
    )
    (repo / "jobs.py").write_text("def run_call(payload):\n    return payload\n", encoding="utf-8")
    resolve_calls(repo)
    (repo / "jobs.py").write_text(
        'from worker import handles\n\n@handles("call")\ndef run_call(payload):\n    return payload\n',
        encoding="utf-8",
    )
    got = [e for e in resolve_calls(repo) if e.how == "dispatch"]
    assert [(e.file, e.callee) for e in got] == [("worker.py", "jobs.run_call")]


# A library that exports module-level objects as its API, as pyjwt does (`decode =
# _jwt_global_obj.decode`), nltk (`download = _downloader.download`) and pyasn1
# (`decode = Decoder()`, a class with __call__, or a subclass inheriting it).
_OBJECT_API = (
    "class Codec:\n"
    "    def decode(self, s):\n"
    "        return s\n\n"
    "class Decoder:\n"
    "    def __call__(self, s):\n"
    "        return s\n\n"
    "class Plain:\n"
    "    pass\n\n"
    "class Strict(Decoder):\n"
    "    pass\n\n"
    "def make():\n"
    "    return Codec()\n\n"
    "_codec = Codec()\n"
    "decode = _codec.decode\n"
    "parse = Decoder()\n"
    "plain = Plain()\n"
    "strict = Strict()\n"
    "made = make()\n"
)


@needs_langserver
def test_a_library_function_exported_as_an_object_resolves_to_its_method(tmp_path):
    env = tmp_path / "env"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(env)], check=True)
    (site,) = (env / "lib").glob("python*/site-packages")
    (site / "objlib").mkdir()
    (site / "objlib" / "__init__.py").write_text(
        "from .api import decode, made, parse, plain, strict\n"
    )
    (site / "objlib" / "api.py").write_text(_OBJECT_API)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import objlib\n"
        "from objlib import decode\n\n"
        "def use(x):\n"
        "    objlib.decode(x)\n"
        "    decode(x)\n"
        "    objlib.parse(x)\n"
        "    objlib.plain(x)\n"
        "    objlib.made(x)\n"
        "    objlib.strict(x)\n",
        encoding="utf-8",
    )
    found = {(e.line, e.callee) for e in resolve_calls(repo, env / "bin" / "python", cache=False)}
    assert found == {
        (5, "objlib.api.Codec.decode"),
        (6, "objlib.api.Codec.decode"),
        (7, "objlib.api.Decoder.__call__"),
        # No __call__ to run, and a function's result is not followed: no target.
        (8, None),
        (9, None),
        # Inherited from Decoder: named for the instance's class.
        (10, "objlib.api.Strict.__call__"),
    }


@pytest.mark.skipif(os.name == "nt", reason="process groups are POSIX")
def test_kill_survives_eperm_from_killpg(monkeypatch):
    # Issue #93: macOS answers EPERM for a group whose members are all zombies.
    proc = subprocess.Popen(["sleep", "60"], start_new_session=True)
    real = os.killpg

    def killpg(pid, sig):
        real(pid, sig)
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "killpg", killpg)
    lsp = object.__new__(resolve_py._Lsp)
    lsp.proc = proc
    lsp._kill()
    assert proc.wait(timeout=10) != 0


@needs_langserver
def test_builtin_fast_path_skips_lsp_and_respects_shadowing(tmp_path, monkeypatch):
    (tmp_path / "ext.py").write_text("def len(x):\n    return 99\n", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "def plain(x):\n"
        "    return len(x) + int(x) + len(list(x)) + dict() + set() + object() + type(x) + frozenset(x)\n"
        "def param_shadow(x, len):\n"
        "    return len(x)\n"
        "def local_shadow(x):\n"
        "    def str(v): return v\n"
        "    return str(x)\n"
        "def lam_shadow(x):\n"
        "    return (lambda len: len(x))(lambda v: v)\n"
        "def match_shadow(x):\n"
        "    match x:\n"
        "        case len:\n"
        "            return len(x)\n"
        "def cls_shadow(x):\n"
        "    class C:\n"
        "        len = lambda v: 7\n"
        "        y = len(x)\n"
        "        def m(self, z):\n"
        "            return len(z)\n"
        "    return C()\n"
        "def dup_def(flag, x):\n"
        "    if flag:\n"
        "        def f(len): return len(x)\n"
        "    else:\n"
        "        def f(x): return len(x)\n"
        "    return f\n",
        encoding="utf-8",
    )
    (tmp_path / "mod_shadow.py").write_text(
        "def len(x): return 42\ndef use(x): return len(x)\n",
        encoding="utf-8",
    )
    (tmp_path / "star.py").write_text(
        "from ext import *\ndef use(x): return len(x)\n",
        encoding="utf-8",
    )
    spy = _Spy(monkeypatch)
    edges = resolve_calls(tmp_path, cache=False)
    by_loc = {(e.file, e.line, e.col): e.callee for e in edges}
    assert by_loc[("app.py", 2, 11)] == "builtins.len"
    assert by_loc[("app.py", 2, 20)] == "builtins.int"
    assert by_loc[("app.py", 2, 29)] == "builtins.len"
    assert by_loc[("app.py", 2, 33)] == "builtins.list.__init__"
    assert by_loc[("app.py", 2, 44)] == "builtins.dict.__init__"
    assert by_loc[("app.py", 2, 53)] == "builtins.set.__init__"
    assert by_loc[("app.py", 2, 61)] == "builtins.object.__init__"
    assert by_loc[("app.py", 2, 72)] == "builtins.type.__init__"
    assert by_loc[("app.py", 2, 82)] == "builtins.frozenset"
    assert by_loc[("app.py", 4, 11)] is None  # param shadows len
    assert by_loc[("app.py", 7, 11)] == "app.local_shadow.str"
    assert by_loc[("app.py", 9, 24)] is None  # lambda param shadows len
    assert by_loc[("app.py", 13, 19)] is None  # match binding shadows len
    assert by_loc[("app.py", 19, 19)] == "builtins.len"  # method does not see class body
    assert by_loc[("mod_shadow.py", 2, 19)] == "mod_shadow.len"
    assert by_loc[("star.py", 2, 19)] == "ext.len"
    assert "app.py" in spy.asked
    # Pure builtin-only repo never starts the LSP at all (in both resolve_calls and calls_in).
    plain_dir = tmp_path / "pure"
    plain_dir.mkdir()
    (plain_dir / "pure.py").write_text("def f(x): return len(x)\n", encoding="utf-8")
    spy.reset()
    pure_edges = resolve_calls(plain_dir, cache=False)
    r = resolve_py.Resolver(plain_dir, cache=False)
    got = r.calls_in({("pure.py", "pure.f")})
    r.close()
    assert spy.starts == 0
    assert [(e.callee, e.how) for e in got] == [("builtins.len", "type-resolved")]
    assert [(e.callee, e.how) for e in pure_edges] == [("builtins.len", "type-resolved")]


@needs_langserver
def test_calls_to_init_filters_unrelated_super_init(tmp_path):
    (tmp_path / "m.py").write_text(
        "from unknown_pkg import ExtBase\n"
        "def make_base(): return object\n"
        "class Base:\n"
        "    def __init__(self): pass\n"
        "class Sub(Base):\n"
        "    def __init__(self): super().__init__()\n"
        "class Other:\n"
        "    def __init__(self): pass\n"
        "class Unrel(Other):\n"
        "    def __init__(self): super().__init__()\n"
        "class Mid(ExtBase):\n"
        "    pass\n"
        "class SubExt(Mid):\n"
        "    def __init__(self): super().__init__()\n"
        "class Dyn(make_base()):\n"
        "    def __init__(self): super().__init__()\n",
        encoding="utf-8",
    )
    r = resolve_py.Resolver(tmp_path, cache=False)
    r._index()
    target = ("m.py", "m.Base.__init__")
    target_cls = {(r.repo.files[r.repo.root / "m.py"], "Base")}

    def init_site(caller):
        return next(
            i for i, s in enumerate(r.repo.sites) if s.caller == caller and s.token == "__init__"
        )

    assert r._keep_init_site(init_site("m.Sub.__init__"), target_cls) is True
    assert r._keep_init_site(init_site("m.Unrel.__init__"), target_cls) is False
    assert r._keep_init_site(init_site("m.SubExt.__init__"), target_cls) is True
    assert r._keep_init_site(init_site("m.Dyn.__init__"), target_cls) is True
    got = r.calls_to({target})
    r.close()
    assert {(e.caller, e.callee) for e in got} == {("m.Sub.__init__", "m.Base.__init__")}


@needs_langserver
def test_injected_callable_attributes_and_cache_updates(tmp_path):
    """Issue #111: self.<attr>(...) resolves to callables injected through
    the constructor (positional, keyword, bound method, default, subclass)
    and updates cleanly across cached rescans without shadowing real methods."""
    (tmp_path / "shell.py").write_text(
        "import subprocess\n"
        "def run_pos(cmd: str, cwd: str):\n"
        "    return subprocess.run(cmd, shell=True, cwd=cwd)\n"
        "def run_default(cmd: str, cwd: str):\n"
        "    return subprocess.run(cmd, shell=True, cwd=cwd)\n"
        "def run_alt(cmd: str, cwd: str):\n"
        "    return subprocess.run(cmd, shell=True, cwd=cwd)\n",
        encoding="utf-8",
    )
    (tmp_path / "handler.py").write_text(
        "from typing import Callable\n"
        "from shell import run_default\n"
        "class GitHandler:\n"
        "    def __init__(self, execute_shell_fn: Callable = run_default, cwd: str = '.'):\n"
        "        self.execute = execute_shell_fn\n"
        "        self.cwd = cwd\n"
        "    def diff(self, path: str):\n"
        "        return self.execute(f'git diff {path}', self.cwd)\n"
        "class SubHandler(GitHandler):\n"
        "    def status(self, path: str):\n"
        "        return self.execute(f'git status {path}', self.cwd)\n"
        "class ShadowHandler(GitHandler):\n"
        "    def execute(self, cmd: str, cwd: str):\n"
        "        return cmd\n"
        "    def run(self, path: str):\n"
        "        return self.execute(path, self.cwd)\n"
        "class Unrelated:\n"
        "    def __init__(self, fn):\n"
        "        self.execute = fn\n"
        "    def go(self, x: str):\n"
        "        return self.execute(x)\n",
        encoding="utf-8",
    )
    caller = tmp_path / "app.py"
    caller.write_text(
        "from handler import GitHandler\n"
        "from shell import run_pos\n"
        "class Runner:\n"
        "    def _exec_method(self, cmd: str, cwd: str):\n"
        "        return cmd\n"
        "    def make(self):\n"
        "        a = GitHandler(run_pos, '/repo')\n"
        "        b = GitHandler(execute_shell_fn=self._exec_method)\n"
        "        return a, b\n",
        encoding="utf-8",
    )
    edges = resolve_calls(tmp_path, cache=True)
    by_caller = {}
    for e in edges:
        by_caller.setdefault(e.caller, set()).add((e.callee, e.how))
    assert ("shell.run_default", "dispatch") in by_caller["handler.GitHandler.diff"]
    assert ("shell.run_pos", "dispatch") in by_caller["handler.GitHandler.diff"]
    assert ("app.Runner._exec_method", "dispatch") in by_caller["handler.GitHandler.diff"]
    assert not any(how == "unresolved" for _, how in by_caller["handler.GitHandler.diff"])
    assert ("shell.run_pos", "dispatch") in by_caller["handler.SubHandler.status"]
    assert by_caller["handler.ShadowHandler.run"] == {
        ("handler.ShadowHandler.execute", "type-resolved")
    }
    assert by_caller["handler.Unrelated.go"] == {(None, "unresolved")}

    # Reverse lookup via calls_to finds self.execute(...) too.
    r = resolve_py.Resolver(tmp_path, cache=True)
    rev = r.calls_to({("shell.py", "shell.run_pos")})
    r.close()
    assert {e.caller for e in rev} >= {"handler.GitHandler.diff", "handler.SubHandler.status"}

    # Updating the caller file invalidates the injected dispatch edges even with cache=True.
    caller.write_text(
        "from handler import GitHandler\n"
        "from shell import run_alt\n"
        "def make():\n"
        "    return GitHandler(execute_shell_fn=run_alt)\n",
        encoding="utf-8",
    )
    edges2 = resolve_calls(tmp_path, cache=True)
    diff2 = {(e.callee, e.how) for e in edges2 if e.caller == "handler.GitHandler.diff"}
    assert ("shell.run_alt", "dispatch") in diff2
    assert ("shell.run_pos", "dispatch") not in diff2


@needs_langserver
def test_injected_callable_thermos_regressions(tmp_path):
    """Regressions for Wave 10 thermos findings on #111: class refs are not
    mapped to __call__, local lambdas do not collide with module functions,
    try/except and match classes preserve enclosing_cls, kwonly/direct/*args
    work, and subclass injected attrs survive a base method."""
    (tmp_path / "mods.py").write_text(
        "def helper(x):\n    return x\n"
        "def direct_fn(x):\n    return x\n"
        "def kw_fn(x):\n    return x\n"
        "def after_star(x):\n    return x\n"
        "def sub_fn(x):\n    return x\n"
        "class CallableClass:\n"
        "    def __call__(self, x):\n        return x\n",
        encoding="utf-8",
    )
    (tmp_path / "handlers.py").write_text(
        "from mods import direct_fn\n"
        "class H:\n"
        "    def __init__(self, fn=None, *, kw=None):\n"
        "        local_h = lambda v: v\n"
        "        self.local_attr = local_h\n"
        "        self.direct_attr = direct_fn\n"
        "        self.fn = fn\n"
        "        self.kw = kw\n"
        "    def run(self, x):\n"
        "        return (self.local_attr(x), self.direct_attr(x), self.fn(x), self.kw(x))\n"
        "class BaseMethod:\n"
        "    def execute(self, x):\n        return x\n"
        "class SubInjected(BaseMethod):\n"
        "    def __init__(self, fn):\n"
        "        self.execute = fn\n"
        "    def go(self, x):\n"
        "        return self.execute(x)\n"
        "class StarH:\n"
        "    def __init__(self, a, b):\n"
        "        self.b = b\n"
        "    def go(self, x):\n"
        "        return self.b(x)\n",
        encoding="utf-8",
    )
    (tmp_path / "callers.py").write_text(
        "from handlers import H, StarH, SubInjected\n"
        "from mods import CallableClass, after_star, kw_fn, sub_fn\n"
        "def wire(items):\n"
        "    H(CallableClass, kw=kw_fn)\n"
        "    StarH(*items, after_star)\n"
        "    SubInjected(sub_fn)\n"
        "try:\n"
        "    raise ImportError()\n"
        "except ImportError:\n"
        "    class TrySvc:\n"
        "        def _exec_try(self, x):\n            return x\n"
        "        def make(self):\n            return H(self._exec_try)\n"
        "match 1:\n"
        "    case 1:\n"
        "        class MatchSvc:\n"
        "            def _exec_match(self, x):\n                return x\n"
        "            def make(self):\n                return H(self._exec_match)\n",
        encoding="utf-8",
    )
    edges = resolve_calls(tmp_path, cache=False)
    by_caller: dict[str, set[tuple[str | None, str]]] = {}
    for e in edges:
        by_caller.setdefault(e.caller, set()).add((e.callee, e.how))
    h_run = by_caller["handlers.H.run"]
    assert ("mods.direct_fn", "dispatch") in h_run
    assert ("mods.kw_fn", "dispatch") in h_run
    assert ("callers.TrySvc._exec_try", "dispatch") in h_run
    assert ("callers.MatchSvc._exec_match", "dispatch") in h_run
    assert not any(c == "mods.helper" for c, _ in h_run)
    assert not any(c == "mods.CallableClass.__call__" for c, _ in h_run)
    assert not any(c == "mods.after_star" for c, _ in by_caller["handlers.StarH.go"])
    assert ("mods.sub_fn", "dispatch") in by_caller["handlers.SubInjected.go"]


@needs_langserver
def test_dynamic_instance_table_and_getattr_dispatch(tmp_path):
    """Issue #95: self.commands[name](...) and getattr(obj, name)(...) dispatch
    to repo methods cleanly without leaking to unknown receivers or private methods."""
    (tmp_path / "ext.py").write_text(
        "class Extension:\n"
        "    def read_file(self, filename: str):\n"
        "        return filename\n"
        "    def _private(self, filename: str):\n"
        "        return filename\n"
        "class Dispatcher:\n"
        "    def __init__(self):\n"
        "        self.commands = {'read': self.local_cmd}\n"
        "    def local_cmd(self, filename: str):\n"
        "        return filename\n"
        "    def run_table(self, name: str, args: dict):\n"
        "        return self.commands[name](**args)\n"
        "    def run_self_getattr(self, name: str, args: dict):\n"
        "        fn = getattr(self, name)\n"
        "        return fn(**args)\n"
        "    def run_ext_getattr(self, ext: Extension, name: str, args: dict):\n"
        "        return getattr(ext, name)(**args)\n"
        "    def run_unknown_getattr(self, obj, name: str, args: dict):\n"
        "        return getattr(obj, name)(**args)\n"
        "    def run_static_private(self, ext: Extension, args: dict):\n"
        "        return getattr(ext, '_private')(**args)\n",
        encoding="utf-8",
    )
    edges = resolve_calls(tmp_path, cache=False)
    by_caller: dict[str, set[tuple[str | None, str]]] = {}
    for e in edges:
        by_caller.setdefault(e.caller, set()).add((e.callee, e.how))
    assert ("ext.Dispatcher.local_cmd", "dispatch") in by_caller["ext.Dispatcher.run_table"]
    assert ("ext.Dispatcher.local_cmd", "dispatch") in by_caller["ext.Dispatcher.run_self_getattr"]
    ext_dyn = by_caller["ext.Dispatcher.run_ext_getattr"]
    assert ("ext.Extension.read_file", "dispatch") in ext_dyn
    assert not any(c == "ext.Extension._private" for c, _ in ext_dyn)
    assert by_caller["ext.Dispatcher.run_unknown_getattr"] == {
        (None, "unresolved"),
        ("builtins.getattr", "type-resolved"),
    }
    assert ("ext.Extension._private", "dispatch") in by_caller["ext.Dispatcher.run_static_private"]

    # P1: calls_to() indexes dynamic dispatch even when injected_map is empty.
    r = resolve_py.Resolver(tmp_path, cache=False)
    rev_ext = r.calls_to({("ext.py", "ext.Extension.read_file")})
    rev_local = r.calls_to({("ext.py", "ext.Dispatcher.local_cmd")})
    r.close()
    assert "ext.Dispatcher.run_ext_getattr" in {e.caller for e in rev_ext}
    assert {"ext.Dispatcher.run_table", "ext.Dispatcher.run_self_getattr"} <= {
        e.caller for e in rev_local
    }

    # P2: reassignment invalidates earlier getattr() bindings in source order.
    rebind = tmp_path / "rebind.py"
    rebind.write_text(
        "class Target:\n"
        "    def danger(self, x):\n        return x\n"
        "    def safe(self, x):\n        return x\n"
        "def other(x):\n    return x\n"
        "def cleared(t: Target, name: str):\n"
        "    fn = getattr(t, name)\n"
        "    fn = other\n"
        "    return fn('x')\n"
        "def replaced(t: Target):\n"
        "    fn = getattr(t, 'danger')\n"
        "    fn = getattr(t, 'safe')\n"
        "    return fn('x')\n",
        encoding="utf-8",
    )
    redges = resolve_calls(tmp_path, cache=False)
    by_r: dict[str, set[str | None]] = {}
    for e in redges:
        by_r.setdefault(e.caller, set()).add(e.callee)
    assert "rebind.Target.danger" not in by_r["rebind.cleared"]
    assert "rebind.Target.danger" not in by_r["rebind.replaced"]
    assert "rebind.Target.safe" in by_r["rebind.replaced"]


def test_python_crossfile_budget(monkeypatch):
    from rowan2.scan import _python_crossfile_budget

    monkeypatch.delenv("ROWAN_CROSSFILE_TIMEOUT", raising=False)
    assert _python_crossfile_budget(420) == 210.0
    assert _python_crossfile_budget(600) == 240.0
    assert _python_crossfile_budget(40) == 30.0
    assert _python_crossfile_budget(0) is None

    monkeypatch.setenv("ROWAN_CROSSFILE_TIMEOUT", "0")
    assert _python_crossfile_budget(420) is None

    monkeypatch.setenv("ROWAN_CROSSFILE_TIMEOUT", "90")
    assert _python_crossfile_budget(420) == 90.0


def test_lsp_expired_budget_kills_and_raises():
    import time

    lsp = object.__new__(resolve_py._Lsp)
    lsp.budget_s = 1.0
    lsp.deadline = time.monotonic() - 0.1
    killed = []
    lsp._kill = lambda: killed.append(True)

    with pytest.raises(resolve_py.LangserverError, match="time budget"):
        lsp._check_budget()
    assert killed == [True]
