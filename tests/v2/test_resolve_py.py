"""rowan2.resolve_py: Pyright-backed call edges, checked against hand-verified cases.

`hard/` is spike 1a's 36 hand-checked edges (expected.json); the other roots come from
benchmark/ground_truth/cross_file, plus `import_fallback/` for the name-match path.
Run with ROWAN2_PYRIGHT pointing at a basedpyright-langserver; without one, everything skips.
"""

import json
from pathlib import Path

import pytest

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
def test_enclosing_call_answer_is_dropped():
    # Asked at `model_dump` (no definition), basedpyright answers with `log_event`.
    got = [(e.col, e.callee, e.how) for e in at("enclosing_call", "app.py", 8)]
    assert got == [(4, "tracing.log_event", "type-resolved"), (51, None, "unresolved")]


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
