"""Calls between functions for Python taint: Opengrep's per-function results stitched
along the resolver's call edges, in the same file or across files.

Opengrep stays the only taint engine, so precision inside a function and sanitizers are
its own. Its own same-file call following (--taint-intrafile) binds `self.m(a, b)`
arguments one parameter off, so it is off and every call goes through here instead,
where `_bind` matches arguments to parameters. This module generates more taint rules
from the same specs, with function parameters and call results as extra sources, and
joins their results backward from the sinks:

* A search pass (`xf-kind`) finds every real source and its kind. A source's value
  can only travel up through returns and then down through arguments, so only the
  functions connected that way to a source are followed (`_Walk.prune`).
* Round 0 runs over the whole repo: which parameters and call results reach a sink of
  each class (`xf-sink`).
* Each later round runs Opengrep over only the files involved, one run per group of
  rules, side by side, each over the files of its own questions. A parameter
  that reaches a sink makes every call site of its function a question: what reaches
  the argument bound to it? A call result that reaches a sink asks what the callee
  returns. `xf-flow` rules answer with parameters, call results and real sources.
  A real source closes a chain; a parameter or a call result opens the next round.

Opengrep on its own assumes every call passes its arguments through to its result. For
calls into repo code that is replaced by what the callee does: those calls are
sanitizers (`opaque_calls`), their results are sources, and a result reaching a sink asks what reaches
the callee's return. A real source there closes a chain; a parameter there leads back
to the matching argument of that same call (pass-through); a call result recurses.

Locations are matched by byte offset: Opengrep reports them, and Python's ast gives
UTF-8 byte columns. Each file is parsed once, only when the walk reaches it, and only
offset tables are kept.

Python calls are resolved on demand: only the calls these walks can follow, found from
the source search before anything is resolved (`demand`). The others are on no path the
walks follow, so they are not coverage gaps.

The walk is the same for TypeScript and JavaScript, and for Go: the resolver
(rowan2.resolve_ts, rowan2.resolve_go) hands over the edges and the offset tables
together, and `_Syntax` holds the few Opengrep shapes that differ per language (how a
parameter, a function body, a return and a call are written). Each language gets a walk
of its own.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from rowan2 import opengrep, resolve_go, stores
from rowan2.guards import Repo, guarded
from rowan2.resolve_py import CallEdge, LangserverError, Resolver, _cache_dir, _module_name
from rowan2.rules import OPENGREP_LANGUAGES, BugClass, RuleSet, Sink, _NoAliasDumper
from rowan2.schema import (
    Assumption,
    EvidenceTier,
    Finding,
    FlowStep,
    Severity,
    SourceKind,
    StepKind,
)

# A round is one Opengrep run and one step across a call, into a callee or back out to
# a caller, so a chain through n functions needs about n rounds. Real chains from an
# entry point to a sink are short, every round costs an Opengrep start, and an unbounded
# walk would follow hub helpers through half a large repo. v1's Go pass stopped at the
# same depth. A node the walk would reach after the last round counts in bounds_hit.
MAX_ROUNDS = 6
# How many calls deep the walk follows a return value into callees within one chain
# (`r = a(x)` where a returns b(x), b returns c(x)...). Each level asks about every call
# whose result reaches the return, so the work grows fast with depth, while helpers
# that hand a value back through more than two levels are rare. Deeper ones count in
# bounds_hit.
MAX_NEST = 2
# A call with more guessed targets than this (overrides, or a Go interface's
# implementations) is a plugin point. The walk still goes back from a sink in any one
# of them to the call, one edge each, but does not walk into all of their return
# values when the call's result reaches a sink: that is where the work grew, and it
# counts once in bounds_hit instead.
MAX_TARGETS = 8
# Opengrep runs going at once, across the walks running side by side (analyze) and the
# rule groups of a round (_Walk.ask_all). Each can take about a gigabyte on a large
# repo, which bounds this more than the cores do.
PARALLEL_RUNS = 6
_SLOTS = threading.BoundedSemaphore(PARALLEL_RUNS)

# Database and ORM reads, as sanitizers for the question "what reaches this function's
# return value?". A record fetched by an attacker-supplied key, as in
# `get_job_by_id(job_id)`, is the database's data, not the attacker's: the key picks
# a row, it does not write one. What an attacker stored earlier is a different taint
# ("store") with its own sources. Without this, Opengrep's argument-to-result
# pass-through marks every lookup helper as returning its parameter. The receiver must
# look like a database handle (the SQL sink's own test), and Session.get only counts with
# a model class first, so an HTTP session's get(url), whose response the caller of a
# fetch helper does control, still passes through. Django's create methods return an
# object built from their arguments, so they are not reads.
_DB_HANDLE = (
    r"(?i)^((.*[._])?(c|cur|cursor|cnx|con|conn|connection|db|database|engine|session"
    r"|sess|tx|txn|transaction)|.*\.cursor\(\))$"
)
_DB_READS = (
    {
        "patterns": [
            {
                "pattern-either": [
                    {"pattern": f"$DB.{m}(...)"}
                    for m in (
                        "execute",
                        "exec",  # SQLModel's Session.exec
                        "scalar",
                        "scalars",
                        "query",
                        "fetchone",
                        "fetchall",
                        "fetchmany",
                        "fetch",
                        "fetchrow",
                        "fetchval",
                    )
                ]
            },
            {"metavariable-regex": {"metavariable": "$DB", "regex": _DB_HANDLE}},
        ]
    },
    {
        "patterns": [
            {"pattern": "$DB.get($MODEL, ...)"},
            {"metavariable-regex": {"metavariable": "$DB", "regex": _DB_HANDLE}},
            {
                "metavariable-regex": {
                    "metavariable": "$MODEL",
                    "regex": r"^([A-Za-z_]\w*\.)*[A-Z][a-z]\w*$",
                }
            },
        ]
    },
    {
        "patterns": [
            {"pattern": "$M.objects.$F(...)"},
            {
                "metavariable-regex": {
                    "metavariable": "$F",
                    "regex": r"^a?(get|filter|exclude|all|first|last|values|values_list|in_bulk)$",
                }
            },
        ]
    },
)

_BUILTIN_METHODS = frozenset(
    name
    for t in (str, bytes, dict, list, set, tuple)
    for name in dir(t)
    if not name.startswith("_")
)
# String, Array, Object, Map, Set, Promise and Function prototype methods: what an
# untyped value, such as parsed JSON, is often one of.
_JS_BUILTIN_METHODS = frozenset(
    (
        "at",
        "charAt",
        "charCodeAt",
        "codePointAt",
        "concat",
        "endsWith",
        "includes",
        "indexOf",
        "lastIndexOf",
        "localeCompare",
        "match",
        "matchAll",
        "normalize",
        "padEnd",
        "padStart",
        "repeat",
        "replace",
        "replaceAll",
        "search",
        "slice",
        "split",
        "startsWith",
        "substring",
        "substr",
        "toLowerCase",
        "toUpperCase",
        "toString",
        "trim",
        "trimEnd",
        "trimStart",
        "valueOf",
        "copyWithin",
        "entries",
        "every",
        "fill",
        "filter",
        "find",
        "findIndex",
        "findLast",
        "findLastIndex",
        "flat",
        "flatMap",
        "forEach",
        "join",
        "keys",
        "map",
        "pop",
        "push",
        "reduce",
        "reduceRight",
        "reverse",
        "shift",
        "some",
        "sort",
        "splice",
        "unshift",
        "values",
        "toSorted",
        "toReversed",
        "toSpliced",
        "with",
        "has",
        "get",
        "set",
        "delete",
        "clear",
        "add",
        "then",
        "catch",
        "finally",
        "hasOwnProperty",
        "toJSON",
        "toFixed",
        "toPrecision",
        "call",
        "apply",
        "bind",
    )
)

Span = tuple[int, int]  # byte offsets, end exclusive


@dataclass(frozen=True)
class _Syntax:
    """The Opengrep shapes and names that differ between languages."""

    languages: tuple[str, ...]  # the Opengrep languages the generated rules run as
    params: dict  # a function parameter, as a source
    defs: tuple[str, ...]  # pattern-inside shapes for "inside a function body"
    args: tuple[str, ...]  # call shapes with an argument $A, callee $N (receiver $O)
    # Call shapes with callee $N (receiver $O), for call results as sources and for the
    # opaque-call sanitizers. The in-file scan adds those sanitizers to every rule of
    # every language, so these must parse as Python too: no `new $N(...)`. Nothing is
    # lost, since a constructor is never opaque and its result is never followed.
    calls: tuple[str, ...]
    ident: re.Pattern  # a name token, as written at a call site
    # Runs of name characters in a file's bytes. A name bound at a call in the file is
    # one of them (`_Walk.present`); TypeScript's private names with and without `#`.
    words: tuple[re.Pattern, ...]
    ctor: str  # the constructor's name
    builtin_methods: frozenset[str]
    # Return value shapes for "what reaches this function's return?", each a sink of its
    # own: Opengrep reports only the outermost of overlapping matches of one sink.
    returns: tuple[tuple[dict, ...], ...] = (({"pattern": "return $X"},),)
    # Assignments of a multi-value call (callee $N, receiver $O) to names, one $P each:
    # each name is a source of its own, for the call's result at its position.
    assigned: tuple[str, ...] = ()
    # Whether an unresolved call counts against its name in opaque_calls: so for Go,
    # whose resolver has no type checker and leaves library method calls on values of
    # unknown type unresolved.
    strict_opaque: bool = False
    # Whether a name-match edge whose name a sink pattern names counts against it in
    # opaque_calls, as a library call does. In TypeScript and Go it is a guess at a
    # call on a receiver of unknown type, which may as well be a library's method of
    # that name (database/sql's Exec, pg's query); in Python it follows an import of
    # the name from repo code.
    guessed_receivers: bool = False
    name_match: str = "resolved by import name, not by type"  # the assumption's wording


_SYNTAX = {
    "python": _Syntax(
        languages=OPENGREP_LANGUAGES["python"],
        params={
            "patterns": [
                {
                    "pattern-either": [
                        {"pattern": "def $F(..., $P, ...):\n  ...\n"},
                        {"pattern": "async def $F(..., $P, ...):\n  ...\n"},
                    ]
                },
                {"focus-metavariable": "$P"},
            ]
        },
        defs=("def $H(...):\n  ...\n", "async def $H(...):\n  ...\n"),
        args=(
            "$N(..., $A, ...)",
            "$O.$N(..., $A, ...)",
            "$N(..., $K=$A, ...)",
            "$O.$N(..., $K=$A, ...)",
        ),
        calls=("$N(...)", "$O.$N(...)"),
        ident=re.compile(r"[A-Za-z_][A-Za-z0-9_]*"),
        words=(re.compile(rb"[A-Za-z0-9_]+"),),
        ctor="__init__",
        builtin_methods=_BUILTIN_METHODS,
    ),
    # Opengrep matches `function $F(...) { ... }` against methods, constructors and
    # arrow functions bound to a name too, and `return $X` against an arrow's expression
    # body; only an arrow passed straight as an argument needs the `=>` shape.
    "typescript": _Syntax(
        languages=OPENGREP_LANGUAGES["typescript"],
        params={
            "patterns": [
                {
                    "pattern-either": [
                        {"pattern": "function $F(..., $P, ...) { ... }"},
                        {"pattern": "(..., $P, ...) => { ... }"},
                    ]
                },
                {"focus-metavariable": "$P"},
            ]
        },
        defs=("function $H(...) { ... }",),
        args=("$N(..., $A, ...)", "$O.$N(..., $A, ...)", "new $N(..., $A, ...)"),
        calls=("$N(...)", "$O.$N(...)"),
        ident=re.compile(r"#?[A-Za-z_$][A-Za-z0-9_$]*"),
        words=(re.compile(rb"[A-Za-z0-9_$]+"), re.compile(rb"#[A-Za-z0-9_$]+")),
        ctor="constructor",
        builtin_methods=_JS_BUILTIN_METHODS,
        guessed_receivers=True,
    ),
}
_SYNTAX["javascript"] = _SYNTAX["typescript"]
# Go: functions, methods (with a receiver) and function literals, each with a variadic
# last parameter as a shape of its own. A multi-value return is asked about one value
# at a time, so an error value quoting an argument is not taken for the result
# (rowan2.resolve_go leaves error positions out of the return table); `return $X` alone
# would match the whole list. A multi-value call's result is followed one position at a
# time too: `r, m, err := f(x)` makes r and m sources of their own, for f's first and
# second results, so taint f returns first never reaches what m reaches. Go has no
# constructors.
_GO_FUNCS = ("func $F(%s) { ... }", "func ($R $RT) $F(%s) { ... }", "func(%s) { ... }")
_SYNTAX["go"] = _Syntax(
    languages=OPENGREP_LANGUAGES["go"],
    params={
        "patterns": [
            {
                "pattern-either": [
                    {"pattern": shape % params}
                    for params in ("..., $P $T, ...", "..., $P ...$T")
                    for shape in _GO_FUNCS
                ]
            },
            {"focus-metavariable": "$P"},
        ]
    },
    defs=("func $H(...) { ... }", "func ($R $RT) $H(...) { ... }"),
    args=("$N(..., $A, ...)", "$O.$N(..., $A, ...)"),
    calls=("$N(...)", "$O.$N(...)"),
    ident=re.compile(r"[A-Za-z_][A-Za-z0-9_]*"),
    words=(re.compile(rb"[A-Za-z0-9_]+"),),
    ctor="",
    builtin_methods=frozenset(),
    returns=(
        ({"pattern": "return $X"}, {"pattern-not": "return $A, $B, ..."}),
        ({"pattern": "return ..., $X, ..."},),
    ),
    assigned=tuple(
        f"..., $P, ... {op} {call}" for op in (":=", "=") for call in ("$N(...)", "$O.$N(...)")
    ),
    strict_opaque=True,
    guessed_receivers=True,
    name_match="matched by method name, not by receiver type",
)


@dataclass(frozen=True)
class Stats:
    """What the cross-file layer could not follow, for LanguageCoverage."""

    calls_unresolved: int = 0
    bounds_hit: int = 0
    unresolved: frozenset[tuple[str, int, int]] = frozenset()  # (file, line, col)
    bounded: tuple[str, ...] = ()  # the file of each bound hit ("" for a whole round)


# ---------------------------------------------------------------------------
# Generated rules
# ---------------------------------------------------------------------------


# Opengrep's regex engine rejects a pattern much past 60 KB, which a large repo's
# name list reaches (letta: 3,000 names), so each list is split into chunks.
CHUNK = 300


def _by_name(names: set[str], var: str, head: list[dict], tail: list[dict]) -> list[dict]:
    """One pattern entry per chunk of names: head, the name regex on var, then tail."""
    ordered = sorted(names)
    out = []
    for i in range(0, len(ordered), CHUNK):
        regex = "^(" + "|".join(re.escape(n) for n in ordered[i : i + CHUNK]) + ")$"
        out.append(
            {
                "patterns": [
                    *head,
                    {"metavariable-regex": {"metavariable": var, "regex": regex}},
                    *tail,
                ]
            }
        )
    return out


def _arg_sinks(names: set[str], syntax: _Syntax) -> list[dict]:
    head = [{"pattern-either": [{"pattern": c} for c in syntax.args]}]
    return _by_name(names, "$N", head, [{"focus-metavariable": "$A"}])


def _field_sinks(names: set[str]) -> list[dict]:
    """The values Go struct literals give these fields, as sinks."""
    head = [{"pattern": "$T{..., $K: $V, ...}"}]
    return _by_name(names, "$K", head, [{"focus-metavariable": "$V"}])


def _return_sinks(names: set[str], syntax: _Syntax) -> list[dict]:
    head = [{"pattern-either": [{"pattern-inside": d} for d in syntax.defs]}]
    out = []
    for shape in syntax.returns:
        out += _by_name(names, "$H", head, [*shape, {"focus-metavariable": "$X"}])
    return out


def _calls(names: set[str], syntax: _Syntax) -> list[dict]:
    """Results of calls by these names, as sources."""
    head = [{"pattern-either": [{"pattern": c} for c in syntax.calls]}]
    return _by_name(names, "$N", head, [])


def _assigned(names: set[str], syntax: _Syntax) -> list[dict]:
    """The names multi-value calls by these names are assigned to, as sources."""
    if not syntax.assigned:
        return []
    head = [{"pattern-either": [{"pattern": a} for a in syntax.assigned]}]
    return _by_name(names, "$N", head, [{"focus-metavariable": "$P"}])


def _rule(
    rule_id: str,
    cls: BugClass,
    sources: list,
    sinks: list,
    ruleset: RuleSet,
    opaque: set[str],
    extra: tuple[dict, ...] = (),
    opaque_args: set[str] = frozenset(),
) -> dict:
    syntax = _SYNTAX[cls.language]
    sanitizers = sorted(
        (
            s
            for s in ruleset.sanitizers
            if s.language == cls.language and cls.sink_class in s.clears
        ),
        key=lambda s: s.id,
    )
    rule = {
        "id": rule_id,
        "mode": "taint",
        "languages": list(syntax.languages),
        "severity": "INFO",
        # Opengrep keeps one result per sink and message, so the message names the
        # parameter or call: one result each. Unbound names stay as written.
        "message": "$P|$O|$N",
        "metadata": {"rowan_xf": cls.id},
        "pattern-sources": sources,
        "pattern-sinks": sinks,
    }
    patterns = [*(s.opengrep for s in sanitizers), *opaque_sanitizers(opaque, cls.language)]
    patterns += _opaque_arg_sanitizers(opaque_args, syntax)
    patterns += extra
    if patterns:
        rule["pattern-sanitizers"] = patterns
    return rule


def _real_sources(ruleset: RuleSet, cls: BugClass) -> list[dict]:
    return [
        s.opengrep
        for s in sorted(ruleset.sources, key=lambda s: s.id)
        if s.language == cls.language and s.kind in cls.source_kinds
    ]


def _kind_rules(ruleset: RuleSet, kinds: set[SourceKind], language: str) -> list[dict]:
    """Search rules that mark where each real source of a kind is."""
    out = []
    for kind in sorted(kinds):
        # A search rule takes no by-side-effect (a taint option Go's decoding sources set).
        patterns = [
            {k: v for k, v in s.opengrep.items() if k != "by-side-effect"}
            for s in sorted(ruleset.sources, key=lambda s: s.id)
            if s.language == language and s.kind == kind
        ]
        out.append(
            {
                "id": f"xf-kind.{kind.value}",
                "languages": list(_SYNTAX[language].languages),
                "severity": "INFO",
                "message": kind.value,
                "metadata": {"rowan_kind": kind.value},
                "pattern-either": patterns,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Per-file offset tables
# ---------------------------------------------------------------------------


@dataclass
class _Func:
    qualname: str  # module.qualname, as CallEdge names it
    name: str
    line: int
    cls: str | None  # the class a method is defined in
    static: bool
    positional: list[str]
    kwonly: list[str]
    variadic: bool = False  # the last positional parameter takes every argument from there on


@dataclass
class _Call:
    span: Span
    key: tuple[int, int]  # (line, char col) of the callee name token, as CallEdge has it
    token: str | None  # `f` in f(), `run` in a.b.run()
    receiver: str | None  # `X` in X.m(...)
    args: list[Span | None]  # positional arguments; None for *starred
    keywords: dict[str, Span]
    star: bool  # has *args or **kwargs, so binding may be unknowable


@dataclass
class _File:
    rel: str
    funcs: dict[str, _Func] = field(default_factory=dict)  # by qualname
    by_line: dict[int, _Func] = field(default_factory=dict)  # by def line
    params: dict[int, tuple[str, str]] = field(default_factory=dict)  # start -> (qualname, name)
    calls: dict[Span, _Call] = field(default_factory=dict)
    by_key: dict[tuple[int, int], _Call] = field(default_factory=dict)
    owners: dict[Span, _Call] = field(default_factory=dict)  # argument -> its call
    returns: dict[Span, str] = field(default_factory=dict)  # return value -> qualname
    # Go: a return value -> its result position, where known
    positions: dict[Span, int] = field(default_factory=dict)
    # Go: a name a multi-value call's results are assigned to -> (call, position)
    assigned: dict[Span, tuple[Span, int]] = field(default_factory=dict)
    multi: set[Span] = field(default_factory=set)  # Go: those multi-value calls
    spans: list[tuple[int, int, str]] = field(default_factory=list)  # function extents
    _called: dict[str, set[str]] | None = None  # by function, built on first use

    def enclosing(self, start: int) -> str | None:
        """The qualname of the innermost function around an offset."""
        inside = [(e - s, q) for s, e, q in self.spans if s <= start < e]
        return min(inside)[1] if inside else None

    def called(self, qualname: str) -> set[str]:
        """The names of the calls made directly in a function ("" for module level)."""
        if self._called is None:
            self._called = {}
            for (start, _), call in self.calls.items():
                if call.token:
                    self._called.setdefault(self.enclosing(start) or "", set()).add(call.token)
        return self._called.get(qualname, set())


def _index(root: Path, rel: str) -> _File:
    data = opengrep.read_source(root / rel, root)
    out = _File(rel)
    tree = None if data is None else opengrep.parse_python(data)
    if tree is None:
        return out
    # Lines as ast (and resolve_py) number them: ended by \r\n, \r or \n, not \f.
    lines = re.split(rb"\r\n|\r|\n", data)
    starts = [0] + [m.end() for m in re.finditer(rb"\r\n|\r|\n", data)]

    def off(line: int, col: int) -> int:
        return starts[line - 1] + col if 0 < line <= len(starts) else -1

    def span(node: ast.AST) -> Span:
        return off(node.lineno, node.col_offset), off(node.end_lineno, node.end_col_offset)

    def char_col(line: int, col: int) -> int:
        text = lines[line - 1] if 0 < line <= len(lines) else b""
        return len(text[:col].decode("utf-8", errors="replace"))

    module = _module_name(Path(rel))

    def walk(node: ast.AST, stack: list[tuple[str, bool]]) -> None:
        for child in ast.iter_child_nodes(node):
            visit(child, stack)

    def visit(node: ast.AST, stack: list[tuple[str, bool]]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            q = ".".join([module, *(n for n, _ in stack), node.name]).lstrip(".")
            a = node.args
            static = any(
                isinstance(d, ast.Name) and d.id == "staticmethod" for d in node.decorator_list
            )
            cls = stack[-1][0] if stack and not stack[-1][1] else None
            fn = _Func(
                q,
                node.name,
                node.lineno,
                cls,
                static,
                [p.arg for p in a.posonlyargs + a.args],
                [p.arg for p in a.kwonlyargs],
            )
            out.funcs[q] = out.by_line[node.lineno] = fn
            out.spans.append((*span(node), q))
            for p in a.posonlyargs + a.args + a.kwonlyargs:
                out.params[off(p.lineno, p.col_offset)] = (q, p.arg)
            for n in [*node.decorator_list, a, node.returns]:
                if n is not None:
                    visit(n, stack)
            for s in node.body:
                visit(s, [*stack, (node.name, True)])
            return
        if isinstance(node, ast.ClassDef):
            for n in [*node.decorator_list, *node.bases, *node.keywords]:
                visit(n, stack)
            for s in node.body:
                visit(s, [*stack, (node.name, False)])
            return
        if isinstance(node, ast.Return) and node.value is not None:
            funcs = [i for i, (_, is_fn) in enumerate(stack) if is_fn]
            if funcs:
                names = [n for n, _ in stack[: funcs[-1] + 1]]
                out.returns[span(node.value)] = ".".join([module, *names]).lstrip(".")
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Attribute):
                line = f.end_lineno or f.lineno
                key = line, char_col(line, (f.end_col_offset or 0) - len(f.attr.encode("utf-8")))
                token = f.attr
                receiver = f.value.id if isinstance(f.value, ast.Name) else None
            else:
                key, receiver = (f.lineno, char_col(f.lineno, f.col_offset)), None
                token = f.id if isinstance(f, ast.Name) else None
            args = [None if isinstance(x, ast.Starred) else span(x) for x in node.args]
            keywords = {k.arg: span(k.value) for k in node.keywords if k.arg}
            star = None in args or any(k.arg is None for k in node.keywords)
            call = _Call(span(node), key, token, receiver, args, keywords, star)
            out.calls[call.span] = call
            out.by_key.setdefault(key, call)
            for a in [*args, *keywords.values()]:
                if a is not None:
                    out.owners[a] = call
        walk(node, stack)

    walk(tree, [])
    return out


def _bind(fn: _Func, call: _Call, name: str) -> Span | None:
    """The argument at `call` that binds parameter `name` of `fn`, if one does."""
    positional = fn.positional
    if fn.cls and not fn.static and call.receiver != fn.cls:
        positional = positional[1:]  # self or cls, bound by the call
    if name in positional:
        i = positional.index(name)
        if i < len(call.args) and None not in call.args[: i + 1]:
            return call.args[i]
    return call.keywords.get(name)


def _binds(fn: _Func, call: _Call, name: str) -> list[Span]:
    """The arguments at `call` that bind parameter `name` of `fn`: _bind's, or for a
    variadic last parameter (Go's `args ...string`) each argument from its position on."""
    if fn.variadic and fn.positional and name == fn.positional[-1]:
        return [a for a in call.args[len(fn.positional) - 1 :] if a is not None]
    span = _bind(fn, call, name)
    return [] if span is None else [span]


def _index_ts(rel: str, data: dict | None) -> _File:
    """A TypeScript, JavaScript or Go file's tables, as rowan2.resolve_ts and
    rowan2.resolve_go hand them over."""
    out = _File(rel)
    if not data:
        return out
    variadic = set(data.get("variadic", ()))
    for qualname, name, line, cls, params in data["funcs"]:
        # static=True: a method's receiver is not a parameter, so nothing is shifted
        fn = _Func(qualname, name, line, cls, True, list(params), [], qualname in variadic)
        out.funcs[qualname] = fn
        out.by_line.setdefault(line, fn)  # the outermost of any sharing a line
    for start, qualname, name in data["params"]:
        out.params[start] = (qualname, name)
    for start, end, line, col, token, receiver, args, star in data["calls"]:
        spans = [None if a is None else (a[0], a[1]) for a in args]
        call = _Call((start, end), (line, col), token, receiver, spans, {}, star)
        out.calls[call.span] = call
        out.by_key.setdefault(call.key, call)
        for a in spans:
            if a is not None:
                out.owners[a] = call
    for start, end, qualname in data["returns"]:
        out.returns[(start, end)] = qualname
    for start, end, i in data.get("results", ()):
        out.positions[(start, end)] = i
    for start, end, cstart, cend, i in data.get("assigns", ()):
        out.assigned[(start, end)] = ((cstart, cend), i)
        out.multi.add((cstart, cend))
    out.spans = [(start, end, qualname) for start, end, qualname in data["spans"]]
    return out


# ---------------------------------------------------------------------------
# Opengrep results
# ---------------------------------------------------------------------------


def _innermost(node: list) -> dict:
    """The location a trace source or sink comes down to (inside same-file calls)."""
    tag, data = node
    return data[0] if tag == "CliLoc" else _innermost(data[2])


@dataclass(frozen=True)
class _Hit:
    cls: str
    origin: tuple[str, int, int]  # file, start, end
    sink: tuple[str, int, int]
    steps: tuple[FlowStep, ...]


def _run(binary: str, root: Path, files: list[str], rules: list[dict], timeout: int):
    """(taint hits, real source spans -> kinds) for these rules, or None on a timeout.
    The files go in batches that fit on a command line (opengrep._batches), all within
    the one timeout. An answer saved by an earlier scan (Answers) is taken instead."""
    text = yaml.dump({"rules": rules}, Dumper=_NoAliasDumper, sort_keys=True, width=1000)
    saved = _ANSWERS.get(root)
    key = saved.key(binary, files, text) if saved else None
    if saved and key and (got := saved.get(key)) is not None:
        return got
    got = _run_opengrep(binary, root, files, text, timeout)
    if saved and key and got is not None:
        saved.put(key, got)
    return got


def _run_opengrep(binary: str, root: Path, files: list[str], text: str, timeout: int):
    results = []
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix="rowan2_xf_") as tmp:
        rules_file = Path(tmp) / "rules.yaml"
        rules_file.write_text(text, encoding="utf-8")
        for batch in opengrep._batches(files):
            left = deadline - time.monotonic()
            try:
                out = opengrep._run(binary, rules_file, root, batch, left) if left > 0 else None
            except subprocess.TimeoutExpired:
                out = None
            if out is None:
                return None
            results += out.get("results", [])
    hits, kinds = [], {}
    for r in results:
        meta = r["extra"]["metadata"]
        if "rowan_kind" in meta:
            at = (r["path"], r["start"]["offset"], r["end"]["offset"])
            kinds.setdefault(at, set()).add(SourceKind(meta["rowan_kind"]))
            continue
        trace = r["extra"]["dataflow_trace"]
        src, snk = _innermost(trace["taint_source"]), _innermost(trace["taint_sink"])
        origin = (src["path"], src["start"]["offset"], src["end"]["offset"])
        sink = (snk["path"], snk["start"]["offset"], snk["end"]["offset"])
        if origin[0] == sink[0] and origin[1:] != sink[1:]:
            # a call source also matches the very call whose argument is the sink
            if origin[1] <= sink[1] and sink[2] <= origin[2]:
                continue
        middle = [
            opengrep._step(v["location"], v["content"], StepKind.propagate)
            for v in trace.get("intermediate_vars", [])
        ]
        steps = [
            *opengrep._source_steps(trace["taint_source"]),
            *middle,
            *opengrep._sink_steps(trace["taint_sink"]),
        ]
        hits.append(_Hit(meta["rowan_xf"], origin, sink, tuple(steps)))
    return sorted(hits, key=lambda h: (h.cls, h.sink, h.origin)), kinds


# ---------------------------------------------------------------------------
# Saved answers
#
# A rescan of an unchanged repo asks Opengrep the same questions again, and those runs
# are most of a warm scan. An answer depends only on the rules, the files run over (path
# and bytes) and the code running: this module and rowan2.opengrep, which build the
# command line and read the output, and the Opengrep binary. All of them make the key,
# so an answer is reused only for the very same run. A file Opengrep skips (over
# MAX_TARGET_BYTES, or not a regular file) is keyed as skipped. The answers a scan used
# are saved after it, one per line, outside the repo; the rest are dropped, so the
# file holds about one scan's worth.
# ---------------------------------------------------------------------------

ANSWERS_FORMAT = 1
_CODE = hashlib.sha256(
    Path(__file__).read_bytes() + b"\0" + Path(opengrep.__file__).read_bytes()
).hexdigest()
_ANSWERS: dict[Path, Answers] = {}  # by scan root, while a scan of it saves answers


class Answers:
    def __init__(self, root: Path, store: Path):
        self.root, self.store = root, store
        self.lock = threading.Lock()
        self.old: dict[str, str] = {}  # key -> answer as a JSON line, parsed when used
        self.used: dict[str, str] = {}
        self.hashes: dict[str, str] = {}  # rel -> sha256, or "-" for a skipped file
        try:
            with store.open(encoding="utf-8") as f:
                for line in f:
                    key, _, answer = line.rstrip("\n").partition("\t")
                    self.old[key] = answer
        except (OSError, ValueError):
            self.old = {}

    def key(self, binary: str, files: list[str], rules: str) -> str | None:
        try:
            st = os.stat(binary)
        except OSError:
            return None
        h = hashlib.sha256(f"{ANSWERS_FORMAT}\0{_CODE}\0{binary}\0{st.st_size}\0".encode())
        h.update(f"{st.st_mtime_ns}\0{len(rules)}\0".encode() + rules.encode())
        for rel in files:
            with self.lock:
                digest = self.hashes.get(rel)
            if digest is None:
                data = opengrep.read_source(self.root / rel, self.root)
                digest = "-" if data is None else hashlib.sha256(data).hexdigest()
                with self.lock:
                    self.hashes[rel] = digest
            h.update(f"\0{rel}\0{digest}".encode())
        return h.hexdigest()

    def get(self, key: str):
        with self.lock:
            line = self.used.get(key) or self.old.get(key)
        if line is None:
            return None
        try:
            raw_hits, raw_kinds = json.loads(line)
            hits = [
                _Hit(cls, tuple(o), tuple(s), tuple(FlowStep(**step) for step in steps))
                for cls, o, s, steps in raw_hits
            ]
            kinds = {tuple(at): {SourceKind(k) for k in ks} for at, ks in raw_kinds}
        except (ValueError, TypeError):  # a malformed line is a miss
            return None
        with self.lock:
            self.used[key] = line
        return hits, kinds

    def put(self, key: str, answer) -> None:
        hits, kinds = answer
        line = json.dumps(
            [
                [
                    [h.cls, h.origin, h.sink, [s.model_dump(mode="json") for s in h.steps]]
                    for h in hits
                ],
                [[at, sorted(k.value for k in ks)] for at, ks in sorted(kinds.items())],
            ],
            separators=(",", ":"),
        )
        with self.lock:
            self.used[key] = line

    def save(self) -> None:
        """Write the answers this scan used, atomically; a failed write is skipped."""
        tmp = self.store.with_name(f"{self.store.name}.{os.getpid()}.tmp")
        try:
            self.store.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tmp.open("w", encoding="utf-8") as f:
                for key, line in sorted(self.used.items()):
                    f.write(f"{key}\t{line}\n")
            os.replace(tmp, self.store)
        except OSError:
            tmp.unlink(missing_ok=True)


@contextlib.contextmanager
def saved_answers(root: Path, enabled: bool = True):
    """Within this, Opengrep runs over root reuse and save answers (Answers)."""
    root = Path(root).resolve()
    store = None
    if enabled and root not in _ANSWERS:
        try:
            cache = _cache_dir().resolve()
        except (OSError, RuntimeError):  # RuntimeError: no home directory
            cache = None
        if cache is not None and not cache.is_relative_to(root):
            name = hashlib.sha256(str(root).encode()).hexdigest()[:32]
            store = cache / f"opengrep-{name}.jsonl"
    if store is None:
        yield
        return
    _ANSWERS[root] = answers = Answers(root, store)
    try:
        yield
    finally:
        del _ANSWERS[root]
        answers.save()


# Line ends as the resolvers count lines: Python's tokenizer at \r\n, \r or \n (not \f
# or the other breaks str.splitlines knows), the TypeScript compiler at U+2028 and
# U+2029 too, tree-sitter (for Go) at \n only.
_PY_LINES = re.compile(r"\r\n|\r|\n")
_TS_LINES = re.compile(r"\r\n|[\r\n\u2028\u2029]")
_GO_LINES = re.compile(r"\n")


class _Lines:
    """Source lines of repo files, read once each."""

    def __init__(self, root: Path):
        self.root, self.cache = root, {}

    def __call__(self, rel: str, line: int) -> str:
        if rel not in self.cache:
            data = opengrep.read_source(self.root / rel, self.root) or b""
            breaks = _PY_LINES if rel.endswith(opengrep.EXTENSIONS["python"]) else _TS_LINES
            breaks = _GO_LINES if rel.endswith(opengrep.EXTENSIONS["go"]) else breaks
            self.cache[rel] = breaks.split(data.decode("utf-8", errors="replace"))
        lines = self.cache[rel]
        return lines[line - 1] if 0 < line <= len(lines) else ""


def _token(lines: _Lines, e: CallEdge, syntax: _Syntax) -> str | None:
    m = syntax.ident.match(lines(e.file, e.line), e.col)
    return m.group() if m else None


def _call_names(root: Path, edges: list[CallEdge], syntax: _Syntax) -> set[str]:
    """The callee name tokens at these calls."""
    lines = _Lines(root)
    return {t for e in edges if (t := _token(lines, e, syntax))}


def _sink_words(ruleset: RuleSet, syntax: _Syntax) -> set[str]:
    """Every name written in the sink patterns of the classes in this syntax, the
    method names in their regexes included: the names a library sink call can have."""
    words = set()
    stack: list = [
        s.opengrep for c in ruleset.classes if _SYNTAX.get(c.language) is syntax for s in c.sinks
    ]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack += node.values()
        elif isinstance(node, list):
            stack += node
        elif isinstance(node, str):
            words.update(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", node))
    return words


def opaque_calls(
    root: Path, edges: list[CallEdge], ruleset: RuleSet, language: str = "python"
) -> set[str]:
    """Names of calls into repo functions, whose pass-through the walk works out from the
    callee instead of assuming it. Left out: names that also call a library somewhere,
    and constructors (an object keeps what it was built from).

    A call Pyright cannot resolve does not count against a name the repo's own calls
    resolve to: it most likely calls that same function (the reading name-match edges
    rest on too), usually through a receiver whose type is unknown, such as a test's
    fixture. Counting it against the name would make every call by that name pass its
    arguments through, so a lookup like get_agent_by_id(agent_id) would hand the id's
    taint to the record it returns. At the unresolved call itself the walk then stops
    and counts it in calls_unresolved instead of guessing. Names of str, bytes, dict,
    list, set and tuple methods are the exception: an untyped value, such as parsed
    JSON, is often one of those, so `data.get(k)` may well be dict.get. In Go
    (strict_opaque) every unresolved call counts against its name.

    A name-match edge in TypeScript or Go (guessed_receivers) counts against its name
    too when a sink pattern of the language names it: it guesses the target of a call
    whose receiver's type is unknown, and making the name opaque on that guess would
    hide a library sink of the same name, such as `db.Exec(query)` on a *sql.DB. Any
    other guessed name stays opaque, as in Python: the walk follows the guess with an
    assumption, and a repo lookup such as GetModel(id) does not hand the id's taint to
    the record it returns at every call by that name."""
    syntax = _SYNTAX[language]
    lines = _Lines(Path(root).resolve())
    sink_words = _sink_words(ruleset, syntax) if syntax.guessed_receivers else set()
    repo, other = set(), set()
    for e in edges:
        token = _token(lines, e, syntax)
        if e.how == "unresolved" and token not in syntax.builtin_methods:
            if syntax.strict_opaque and token:
                other.add(token)
            continue
        ctor = e.callee is not None and e.callee.endswith("." + syntax.ctor)
        if e.callee_file and e.callee_line and not ctor:
            ctor = lines(e.callee_file, e.callee_line).lstrip().startswith("class ")
        guess = e.how == "name-match" and token in sink_words
        if token:
            (repo if e.callee_file and not ctor and not guess else other).add(token)
    return repo - other


def opaque_sanitizers(opaque: set[str], language: str = "python") -> list[dict]:
    """Sanitizer patterns that stop these calls passing taint from their arguments to
    their result. `exact` clears the call's result only: without it Opengrep clears
    everything inside the call too, so a sink in its arguments, such as the argument
    an argument question asks about or `log(cursor.execute(sql))`, would go unseen."""
    return [{**p, "exact": True} for p in _calls(opaque, _SYNTAX[language])]


def _opaque_arg_sanitizers(names: set[str], syntax: _Syntax) -> list[dict]:
    """For calls into repo functions whose results are sources of the same rule: their
    arguments and receiver are clean where they are passed, so the result carries
    none of their taint, only its own as a source (a sanitizer on the call itself
    would erase that source). Without this, a call result tainted further up passed
    through every other repo call, such as a lookup `get_model(name)` that returns a
    stored record.

    `exact` keeps a sink nested deeper inside an argument, but Opengrep checks no
    direct argument of a sanitized call, so an argument that is itself a call with
    arguments, which may be a sink's (`get_model(open(path))`, `save(build(name))`
    with build asked about), is left as it was: there the call still passes taint
    through. A call without arguments, as in `get_model(name.String())`, is cleared."""
    head = [{"pattern-either": [{"pattern": c} for c in (*syntax.args, "$A.$N(...)")]}]
    tail = [{"focus-metavariable": "$A"}, _NOT_A_CALL_WITH_ARGS]
    return [{**p, "exact": True} for p in _by_name(names, "$N", head, tail)]


# Text that is not a call with an argument: no "(" followed, after any space, by
# something other than ")", or a last character other than ")".
_NOT_A_CALL_WITH_ARGS = {
    "metavariable-regex": {
        "metavariable": "$A",
        "regex": r"^(?:(?![\s\S]*\(\s*[^\s)])|[\s\S]*[^\s)]\s*$)",
    }
}


# ---------------------------------------------------------------------------
# The backward walk
# ---------------------------------------------------------------------------

# Graph nodes, all starting with the class id:
#   (cls, "param", file, qualname, name, ctx, f)  a parameter that leads to a sink: only
#                                              its field f when f is not "" (Go)
#   (cls, "arg", file, start, end, ctx)        an argument that leads to a sink
#   (cls, "field", file, start, end, ctx)      the value a struct literal gives the field
#                                              an argument's parameter leads on (Go)
#   (cls, "result", file, start, end, ctx, i)  a call whose result leads to a sink: its
#                                              result at position i (Go), -1 for all
#   (cls, "source", file, start, end, kind)    a real source: the start of a chain
#   (cls, "sink", file, start, end)            a class sink: the end of a chain
# ctx is the stack of calls (file, start, end) the walk entered through their return
# value. A parameter reached with a ctx leads back out to that call only, not to every
# caller, so a chain never enters a function from one call and leaves through another.
# Edges point from source side to sink side and carry the flow steps between, plus the
# CallEdge when they cross a call.


class _Walk:
    def __init__(
        self,
        root: Path,
        ruleset: RuleSet,
        edges: list[CallEdge],
        opaque: set[str],
        timeout: int,
        classes: list[BugClass] | None = None,
        language: str = "python",
        tables: dict[str, dict] | None = None,
    ):
        self.root, self.ruleset, self.opaque, self.timeout = root, ruleset, opaque, timeout
        self.language, self.syntax, self.tables = language, _SYNTAX[language], tables or {}
        if classes is None:
            classes = [c for c in ruleset.classes if c.language == language]
        self.classes = {c.id: c for c in classes}
        self.binary = opengrep.find_opengrep()
        if self.binary is None:
            raise opengrep.OpengrepError("opengrep not found; run `rowan install-engine`")
        self.by_site: dict[tuple[str, int, int], list[CallEdge]] = {}
        self.callers: dict[tuple[str, int], list[CallEdge]] = {}
        for e in edges:
            self.by_site.setdefault((e.file, e.line, e.col), []).append(e)
            if e.callee_file and e.callee_line:
                self.callers.setdefault((e.callee_file, e.callee_line), []).append(e)
        self.edges = edges
        self.call_names: set[str] = set()  # calls whose results are sources
        # caller and callee functions, as (file, qualname)
        self.up: dict[tuple[str, str], set[tuple[str, str]]] = {}
        self.down: dict[tuple[str, str], set[tuple[str, str]]] = {}
        for e in edges:
            if e.callee_file and e.callee:
                caller, callee = (e.file, e.caller), (e.callee_file, e.callee)
                self.up.setdefault(callee, set()).add(caller)
                self.down.setdefault(caller, set()).add(callee)
        self.near: set[tuple[str, str]] = set()  # may hold a value from a real source
        self.kinds: dict[tuple[str, int, int], set[SourceKind]] = {}  # real source spans
        self.files: dict[str, _File] = {}
        self.words: dict[str, set[str]] = {}  # by file, built on first use
        self.guard_repo = Repo(root)  # parsed files for the guard check
        self.go_fields: dict[str, resolve_go.Fields] = {}  # by file, built on first use
        self.out: dict[tuple, dict[tuple, tuple]] = {}  # origin -> target -> (steps, edge)
        self.seen: set[tuple] = set()
        self.asked: set[tuple] = set()  # questions Opengrep has answered
        self.answers: dict[tuple, list[_Hit]] = {}  # (cls, file, start, end) of a sink -> hits
        self.next: set[tuple] = set()
        self.sources: set[tuple] = set()
        self.unresolved: set[tuple] = set()
        self.bounded: set[tuple] = set()
        self.round = 0
        # class id -> file -> (line, col) of the calls whose arguments are its only
        # sinks, or None for the class sink patterns as they are (dep_flows)
        self.sites: dict[str, dict[str, list[tuple[int, int]]]] | None = None

    def file(self, rel: str) -> _File:
        if rel not in self.files:
            if self.language == "python":
                self.files[rel] = _index(self.root, rel)
            else:
                self.files[rel] = _index_ts(rel, self.tables.get(rel))
        return self.files[rel]

    def link(self, origin: tuple, target: tuple, steps: tuple, edge: CallEdge | None) -> None:
        self.out.setdefault(origin, {}).setdefault(target, (steps, edge))

    def gaps(self) -> set[tuple]:
        """The bounds hit that are coverage gaps. A node cut off where every path from
        it to a sink crosses a subclass override edge (how="override", from
        rowan2.resolve_py or rowan2.resolve_ts) is left out: those paths are tried on
        top of the ones the resolver's own answers give, and were never tried, or
        counted, without them.
        A path the walk follows without them is never cut short by them, since each
        round goes one call further from the sinks and a node is followed from the
        first round that reaches it."""
        into: dict[tuple, list[tuple[tuple, CallEdge | None]]] = {}
        for origin, targets in self.out.items():
            for target, (_, edge) in targets.items():
                into.setdefault(target, []).append((origin, edge))
        direct = {t for targets in self.out.values() for t in targets if t[1] == "sink"}
        todo = list(direct)
        while todo:
            for origin, edge in into.get(todo.pop(), []):
                if origin not in direct and (edge is None or edge.how != "override"):
                    direct.add(origin)
                    todo.append(origin)
        return {n for n in self.bounded if n in direct or n not in self.out}

    def reach(self, node: tuple) -> None:
        """Queue a node that needs an Opengrep question in the next round."""
        if node in self.seen:
            return
        self.seen.add(node)
        if self.round + 1 > MAX_ROUNDS:
            self.bounded.add(node)
        else:
            self.next.add(node)

    def origin(self, hit: _Hit, ctx: tuple) -> tuple | None:
        """The graph node a hit starts from, or None when it is not a node."""
        path, start, end = hit.origin
        paired = self.kinds.get(hit.origin, set()) & set(self.classes[hit.cls].source_kinds)
        if paired:
            return (hit.cls, "source", path, start, end, min(paired).value)
        f = self.file(path)
        if start in f.params:
            qualname, name = f.params[start]
            field_name = self.read_field(path, qualname, name, hit.sink)
            return (hit.cls, "param", path, qualname, name, ctx, field_name)
        if (start, end) in f.assigned:
            (start, end), i = f.assigned[(start, end)]
            return (hit.cls, "result", path, start, end, ctx, i)
        # A multi-value call reaches a sink only through the names its results are
        # assigned to, each a source of its own, so the call itself is not one.
        if (start, end) in f.calls and (start, end) not in f.multi:
            return (hit.cls, "result", path, start, end, ctx, -1)
        return None

    def arrive(self, node: tuple) -> None:
        """Handle a node just linked into the graph."""
        if node[1] == "source":
            self.sources.add(node)
        elif node[1] == "result":
            self.reach(node)
        elif node[1] == "param" and node not in self.seen:
            self.seen.add(node)
            cls, _, path, qualname, name, ctx, field_name = node
            fn = self.file(path).funcs.get(qualname)
            if fn is None:
                return
            if ctx:  # entered from a call through its return: back out to that call only
                cfile, start, end = ctx[-1]
                key = self.file(cfile).calls[(start, end)].key
                edges = [
                    e
                    for e in self.by_site.get((cfile, *key), [])
                    if (e.callee_file, e.callee_line) == (path, fn.line)
                ]
            else:
                edges = [
                    e
                    for e in self.callers.get((path, fn.line), [])
                    if (e.file, e.caller) in self.near
                ]
            for e in edges:
                call = self.file(e.file).by_key.get((e.line, e.col))
                if call is None:
                    continue
                spans = _binds(fn, call, name)
                if not spans and call.star:  # *args or **kwargs may carry it; cannot tell
                    self.unresolved.add((e.file, e.line, e.col))
                for span in spans:
                    value = self.field_value(e, span, field_name) if field_name else None
                    if value == ():
                        continue  # the field is zero there
                    if value is None:
                        arg = (cls, "arg", e.file, *span, ctx[:-1])
                    else:
                        arg = (cls, "field", e.file, *value, ctx[:-1], field_name)
                    self.link(arg, node, (), e)
                    self.reach(arg)

    # -- struct fields (Go) ----------------------------------------------------

    def fields(self, rel: str) -> resolve_go.Fields:
        if rel not in self.go_fields:
            self.go_fields[rel] = resolve_go.Fields(self.root, rel)
        return self.go_fields[rel]

    def func_start(self, rel: str, qualname: str) -> int | None:
        return next((s for s, _, q in self.file(rel).spans if q == qualname), None)

    def kept(self, rel: str, methods: list[tuple[int, int]], field_name: str) -> bool:
        """Whether each of these method calls in rel is type-resolved to repo methods
        that leave their receiver's field `field_name` as it was."""
        for key in methods:
            edges = self.by_site.get((rel, *key), [])
            if not edges:
                return False
            for e in edges:
                if e.how != "type-resolved" or not e.callee_file or not e.callee_line:
                    return False
                fn = self.file(e.callee_file).by_line.get(e.callee_line)
                start = self.func_start(e.callee_file, fn.qualname) if fn else None
                if start is None or not self.fields(e.callee_file).receiver_kept(start, field_name):
                    return False
        return True

    def read_field(self, path: str, qualname: str, name: str, sink: tuple) -> str:
        """The one field of parameter `name` a hit's sink reads (`name.F`, or deeper),
        when the function leaves that field as it came in; else "". The parameter then
        leads to the sink through that field alone."""
        if self.language != "go" or sink[0] != path:
            return ""
        facts = self.fields(path)
        field_name = facts.read(sink[1], sink[2], name)
        start = self.func_start(path, qualname)
        if field_name is None or start is None:
            return ""
        methods = facts.unchanged(start, name, field_name, (sink[1], sink[2]))
        return field_name if methods is not None and self.kept(path, methods, field_name) else ""

    def field_value(self, e: CallEdge, span: Span, field_name: str) -> Span | None:
        """What the argument at span gives the field, when a struct literal there fixes
        it (resolve_go.Fields.value): the value's span, or () when the literal leaves
        out a field its repo struct type declares, which is then zero. None otherwise."""
        start = self.func_start(e.file, e.caller)
        got = self.fields(e.file).value(start, *span, field_name) if start is not None else None
        if got is None or not self.kept(e.file, got[2], field_name):
            return None
        lit, value, _ = got
        if value is not None:
            return value
        structs = self.tables.get(e.file, {}).get("structs", ())
        declared = any((s, end) == lit and field_name in names for s, end, names in structs)
        return () if declared else None

    def present(self, files: list[str]) -> set[str]:
        """The names written anywhere in these files. The call names in a rule are only
        matched against calls in the files it runs over, so names not among these
        are left out: the same matches from rules a fraction of the size."""
        out = set()
        for rel in files:
            if rel not in self.words:
                data = opengrep.read_source(self.root / rel, self.root) or b""
                found = (w.decode() for p in self.syntax.words for w in p.findall(data))
                self.words[rel] = set(found)
            out |= self.words[rel]
        return out

    def rules(
        self,
        prefix: str,
        cls: BugClass,
        sinks: list,
        files: list[str],
        real: bool,
        asked: set[str] = frozenset(),
        extra: tuple[dict, ...] = (),
    ) -> list[dict]:
        """Rules for one class: parameters, call results, and (when asked) real sources
        each in a rule of their own. In one rule, a source that is the whole sink
        expression (`run_it(foo(x))`) hides the other sources inside it."""
        present = self.present(files)
        call_names = self.call_names & present
        calls = _calls(call_names, self.syntax) + _assigned(call_names, self.syntax)
        groups = {"params": [self.syntax.params], "calls": calls}
        if real:
            groups["src"] = self.src(cls)
        # Repo calls do not pass taint through on their own: the walk follows the
        # callee instead. Except calls asked about (Opengrep checks no sink that is a
        # direct argument of a sanitized call, exact or not; `exact` only keeps sinks
        # nested deeper). In the calls rule the source calls clear their arguments
        # instead of their result, which is a source there (_opaque_arg_sanitizers).
        opaque = (self.opaque & present) - asked
        return [
            _rule(
                f"{prefix}-{name}.{cls.id}",
                cls,
                sources,
                sinks,
                self.ruleset,
                opaque - call_names if name == "calls" else opaque,
                extra,
                opaque & call_names if name == "calls" else set(),
            )
            for name, sources in groups.items()
            if sources
        ]

    def ask(self, files: list[str], rules: list[dict]) -> list[_Hit] | None:
        got = self.ask_one(files, rules)
        if got is None:
            return None
        hits, kinds = got
        for at, k in kinds.items():
            self.kinds.setdefault(at, set()).update(k)
        return hits

    def ask_one(self, files: list[str], rules: list[dict]):
        """_run, once a slot is free."""
        with _SLOTS:
            return _run(self.binary, self.root, files, rules, self.timeout)

    def ask_all(self, groups: list[tuple[list[str], list[dict]]]) -> list[_Hit] | None:
        """ask() for each (files, rules) group, as Opengrep runs side by side. One run
        applies a file's rules one after another, so a large file asked many questions
        held up a whole round; separate runs spread those rules over the cores."""
        with ThreadPoolExecutor(max_workers=PARALLEL_RUNS) as pool:
            got = list(pool.map(lambda g: self.ask_one(*g), groups))
        if any(g is None for g in got):
            return None
        hits = []
        for group_hits, kinds in got:
            hits += group_hits
            for at, k in kinds.items():
                self.kinds.setdefault(at, set()).update(k)
        return sorted(hits, key=lambda h: (h.cls, h.sink, h.origin))

    def src(self, cls: BugClass) -> list[dict]:
        """The source patterns of a class's rules."""
        return _real_sources(self.ruleset, cls)

    def sinks(self, cls: BugClass) -> list[dict]:
        return [s.opengrep for s in sorted(cls.sinks, key=lambda s: s.id)]

    def sink_nodes(self, hit: _Hit) -> list[tuple]:
        """The sink nodes a round 0 hit ends at. With `sites`, a hit counts only inside
        an argument of one of its class's calls, and the call is the sink."""
        if self.sites is None:
            return [(hit.cls, "sink", *hit.sink)]
        path, start, end = hit.sink
        f = self.file(path)
        for key in self.sites.get(hit.cls, {}).get(path, []):
            call = f.by_key.get(key)
            args = [a for a in [*call.args, *call.keywords.values()] if a] if call else []
            if any(a[0] <= start and end <= a[1] for a in args):
                return [(hit.cls, "sink", path, *call.span)]
        return []

    def run(self) -> None:
        self.follow(self.search())

    def search(self) -> list[str]:
        """Find every real source (self.kinds). The files to follow, or none when no
        chain can start."""
        files = opengrep.sources(self.root, set(self.syntax.languages))
        kinds = {k for cls in self.classes.values() for k in cls.source_kinds}
        if not files:
            return []
        if self.ask(files, _kind_rules(self.ruleset, kinds, self.language)) is None:
            self.bounded.add(("source search",))
            return []
        if not self.kinds:
            return []  # no real source anywhere, so no chain can start
        return files

    def follow(self, files: list[str]) -> None:
        """The walk from the sinks, after search()."""
        if not files:
            return
        self.prune()
        # A round 0 hit leads somewhere only from the functions the walk follows, the
        # callees of their calls, or a real source; hits in other files are never
        # followed, so round 0 skips those files.
        keep = {path for path, _ in self.near} | {path for path, _, _ in self.kinds}
        keep |= {
            e.callee_file for e in self.edges if e.callee_file and (e.file, e.caller) in self.near
        }
        self.walk([f for f in files if f in keep], real=False)

    def walk(self, files: list[str], real: bool) -> None:
        """Round 0 over these files, then the rounds it leads to. `real` puts the
        sources in round 0 too, for sinks the in-file scan does not report."""
        if not files:
            return  # Opengrep given no files would scan the whole directory
        rules = []
        for cls in self.classes.values():
            rules += self.rules("xf-sink", cls, self.sinks(cls), files, real=real)
        hits = self.ask(files, rules)
        if hits is None:
            self.bounded.add(("round 0",))
            hits = []
        for hit in hits:
            node = self.origin(hit, ())
            targets = self.sink_nodes(hit) if node is not None else []
            for target in targets:
                self.link(node, target, hit.steps, None)
            if targets:
                self.arrive(node)
        while self.next:
            self.round += 1
            frontier, self.next = sorted(self.next), set()
            self.step(frontier)

    def prune(self) -> None:
        """Find the functions a real source's value can be in, from the source search.

        A value leaves a function through its return (to callers) and enters one
        through arguments (to callees), so a chain goes up from the source's function
        and then down: only callees of the source's callers, at any depth, can hold it,
        and only those callers can return it. The walk follows nothing else.
        """
        start = set()
        for path, s, _ in sorted(self.kinds):
            q = self.file(path).enclosing(s)
            if q:
                start.add((path, q))
        self.near = _closure(_closure(start, self.up), self.down)
        # Results of repo calls are sources (the callee may return a source or pass
        # an argument through), and so are unresolved calls, to be counted when reached.
        near = [e for e in self.edges if (e.file, e.caller) in self.near]
        repo = [e for e in near if e.callee_file]
        unresolved = [e for e in near if e.how == "unresolved"]
        self.call_names = _call_names(self.root, repo + unresolved, self.syntax)

    def batches(self, asked: dict[str, set[tuple[str, str]]]) -> list[set[str]]:
        """Split the call names asked about into groups that each get a rule of their
        own. An asked call cannot be a sanitizer in its rule, so there it passes its
        arguments through again: in `q = apply_a(q, name); apply_b(q)`, asking about
        both calls in one rule would carry `name` into apply_b's argument. A name joins
        a group only when no call by another name in the group is made in a function
        it is asked in, and the other way round. Two calls by the same name in one
        function still share a rule, so they can still pass taint to each other."""
        groups: list[tuple[set[str], set[str]]] = []  # (names, names called near them)
        for name in sorted(asked):
            near = set().union(*(self.file(p).called(q) for p, q in asked[name]))
            for names, called in groups:
                if not (near & names) and name not in called:
                    names.add(name)
                    called |= near
                    break
            else:
                groups.append(({name}, near))
        return [names for names, _ in groups]

    def step(self, frontier: list[tuple]) -> None:
        # What to ask: the arguments, and the return values of the callees of the results.
        args: dict[tuple, list[tuple]] = {}  # (cls, file, start, end) -> [arg node]
        returns: dict[tuple, list[tuple]] = {}  # (cls, file, qualname) -> [(result, edge)]
        fields: dict[tuple, list[tuple]] = {}  # (cls, file, start, end, field) -> [node]
        for node in frontier:
            cls, kind, path, start, end, ctx = node[:6]
            if kind == "field":
                fields.setdefault((cls, path, start, end, node[6]), []).append(node)
                continue
            if kind == "arg":
                if self.file(path).owners[(start, end)].token:
                    args.setdefault((cls, path, start, end), []).append(node)
                continue
            if len(ctx) >= MAX_NEST:
                self.bounded.add(node)
                continue
            call = self.file(path).calls[(start, end)]
            near = [
                e
                for e in self.by_site.get((path, *call.key), [])
                if (e.file, e.caller) in self.near
            ]
            guessed = {e.callee for e in near if e.how in ("name-match", "override")}
            if len(guessed) > MAX_TARGETS:
                self.bounded.add(("", "wide call", path, *call.key))
                continue
            for e in near:
                if e.how == "unresolved":
                    self.unresolved.add((e.file, e.line, e.col))
                elif e.callee_file and e.callee_line:
                    fn = self.file(e.callee_file).by_line.get(e.callee_line)
                    if fn is not None and fn.name != self.syntax.ctor:
                        returns.setdefault((cls, e.callee_file, fn.qualname), []).append((node, e))
        # Opengrep answers each question once; a node met again in another context
        # reuses the answer.
        new = [*sorted(set(args) - self.asked), *sorted(set(returns) - self.asked)]
        new += sorted(set(fields) - self.asked)
        if new:
            # cls -> (call name -> functions it is asked in, def names, their files)
            names: dict[str, tuple[dict[str, set[tuple[str, str]]], set[str], set[str]]] = {}
            field_names: dict[str, dict[str, set[str]]] = {}  # cls -> field -> files
            wanted = set()  # the sinks asked about: only their answers are kept
            for key in new:
                cls, path = key[0], key[1]
                arg_names, ret_names, ret_files = names.setdefault(cls, ({}, set(), set()))
                f = self.file(path)
                if len(key) == 5:
                    field_names.setdefault(cls, {}).setdefault(key[4], set()).add(path)
                    wanted.add(key[:4])
                elif len(key) == 4:
                    func = (path, f.enclosing(key[2]) or "")
                    arg_names.setdefault(f.owners[key[2:]].token, set()).add(func)
                    wanted.add(key)
                else:
                    ret_names.add(f.funcs[key[2]].name)
                    ret_files.add(path)
                    wanted.update((cls, path, *sp) for sp, q in f.returns.items() if q == key[2])
            # Each group of rules runs only over the files its own questions are in: a
            # sink asked about is the argument of one call, or a return value, so only
            # the rules for that call's name, or for returns, can answer it.
            groups = []  # (files, rules)
            for cls_id, (arg_names, ret_names, ret_files) in sorted(names.items()):
                cls = self.classes[cls_id]
                for i, batch in enumerate(self.batches(arg_names)):
                    sinks = _arg_sinks(batch, self.syntax)
                    files = sorted({path for name in batch for path, _ in arg_names[name]})
                    rules = self.rules(f"xf-flow{i}", cls, sinks, files, real=True, asked=batch)
                    groups.append((files, rules))
                if ret_names:
                    # Return values get rules of their own, with database reads as
                    # sanitizers (_DB_READS).
                    sinks = _return_sinks(ret_names, self.syntax)
                    files = sorted(ret_files)
                    rules = self.rules("xf-ret", cls, sinks, files, real=True, extra=_DB_READS)
                    groups.append((files, rules))
            for cls_id, by_field in sorted(field_names.items()):
                files = sorted(set().union(*by_field.values()))
                rules = self.rules(
                    "xf-field", self.classes[cls_id], _field_sinks(set(by_field)), files, real=True
                )
                groups.append((files, rules))
            hits = self.ask_all(groups)
            if hits is None:
                self.bounded.update(frontier)
                return
            self.asked.update(new)
            for hit in hits:
                if (hit.cls, *hit.sink) in wanted:
                    self.answers.setdefault((hit.cls, *hit.sink), []).append(hit)
        asked = [(key, targets) for key, targets in sorted(args.items())]
        asked += [(key[:4], targets) for key, targets in sorted(fields.items())]
        for key, targets in asked:
            for hit in self.answers.get(key, []):
                # An argument's sources are in its own function, so they share its context.
                for target in targets:
                    node = self.origin(hit, target[5])
                    if node is not None:
                        self.link(node, target, hit.steps, None)
                        self.arrive(node)
        for (cls, path, qualname), results in sorted(returns.items()):
            f = self.file(path)
            spans = sorted(sp for sp, q in f.returns.items() if q == qualname)
            hits = [(sp, h) for sp in spans for h in self.answers.get((cls, path, *sp), [])]
            for at, hit in hits:
                # A helper that exits unless the value it returns passed a closed-shape
                # check returns only checked values.
                if guarded(self.guard_repo, list(hit.steps), self.classes[cls].cwe):
                    continue
                for result, e in results:
                    # Only the return values at the result's own position, if both known.
                    i = result[6]
                    if i >= 0 and f.positions.get(at, i) != i:
                        continue
                    # Inside the callee, remember the call it must return to.
                    node = self.origin(hit, (*result[5], tuple(result[2:5])))
                    if node is not None:
                        self.link(node, result, hit.steps, e)
                        self.arrive(node)

    # -- chains --------------------------------------------------------------

    def findings(self) -> list[Finding]:
        return [self.finding(src, *chain) for src, _, *chain in self.chains()]

    def chains(self, starts: set[tuple] | None = None):
        """(start node, sink node, flow steps, assumptions) for each chain found from
        the real sources, or from `starts`."""
        for src in sorted(self.sources if starts is None else starts):
            pred: dict[tuple, tuple | None] = {src: None}
            queue = deque([src])
            while queue:
                node = queue.popleft()
                for target in sorted(self.out.get(node, {})):
                    if target in pred:
                        continue
                    pred[target] = node
                    if target[1] == "sink":
                        yield src, target, *self.chain(src, target, pred)
                    else:
                        queue.append(target)

    def chain(self, src: tuple, sink: tuple, pred: dict) -> tuple[list[FlowStep], list]:
        hops = []
        node = sink
        while pred[node] is not None:
            hops.append((pred[node], node))
            node = pred[node]
        steps: list[FlowStep] = []
        assumptions = []
        seen = set()  # a call entered and returned through is one assumption
        for origin, target in reversed(hops):
            seg, edge = self.out[origin][target]
            if edge is not None:
                if edge.how == "name-match" and (edge.file, edge.line) not in seen:
                    seen.add((edge.file, edge.line))
                    assumptions.append(
                        Assumption(
                            kind="name-match-call",
                            file=edge.file,
                            line=edge.line,
                            detail=f"call to {edge.callee} {self.syntax.name_match}",
                        )
                    )
                elif edge.how == "override" and (edge.file, edge.line) not in seen:
                    seen.add((edge.file, edge.line))
                    assumptions.append(
                        Assumption(
                            kind="override-call",
                            file=edge.file,
                            line=edge.line,
                            detail=f"call taken to run the subclass override {edge.callee}",
                        )
                    )
            for s in seg:
                key = (s.file, s.line, s.column, s.snippet)
                if (
                    not steps
                    or (steps[-1].file, steps[-1].line, steps[-1].column, steps[-1].snippet) != key
                ):
                    steps.append(s.model_copy(update={"kind": StepKind.propagate}))
            if edge is not None and steps:
                # a call hop: an argument into the callee, or the callee's return value out
                note = f"{'argument to' if target[1] == 'param' else 'returned by'} {edge.callee}"
                steps[-1] = steps[-1].model_copy(update={"note": note})
        steps[0] = steps[0].model_copy(update={"kind": StepKind.source})
        steps[-1] = steps[-1].model_copy(update={"kind": StepKind.sink})
        return steps, assumptions

    def finding(self, src: tuple, steps: list[FlowStep], assumptions: list) -> Finding:
        cls = self.classes[src[0]]
        kind = SourceKind(src[5])
        return Finding(
            rule=f"{cls.id}.{kind.value}",
            cwe=cls.cwe,
            base_severity=cls.base_severity,
            evidence_tier=EvidenceTier.taint_flow,
            source_kind=kind,
            flow=steps,
            assumptions=assumptions,
            message=" ".join(cls.message.split()),
        )


# ---------------------------------------------------------------------------
# Stores: second-order flows
# ---------------------------------------------------------------------------


def _meeting(accesses: list[stores.Access], at: tuple[str, int, int]) -> list[stores.Access]:
    """The accesses whose span contains, or lies inside, an Opengrep location. Opengrep
    reports the outermost of overlapping sink matches (a whole `args=[a, b]` list) and
    sometimes the innermost source match (`store.get` of `store.get(k)`)."""
    path, start, end = at
    return [
        a
        for a in accesses
        if a.file == path
        and ((a.start <= start and end <= a.end) or (start <= a.start and a.end <= end))
    ]


class _StoreWalk(_Walk):
    """One side of the stores. With `reads`, those reads are the only sources: which
    stored values reach a sink? With `writes` (by class), those writes are the only
    sinks and the real sources the sources: which writes store tainted values? Round 0
    puts the sources in too, since the in-file scan reports neither, and runs only over
    the files of the functions a source's value can be in."""

    def __init__(self, *args, reads=None, writes=None, kinds=None, **kw):
        super().__init__(*args, **kw)
        self.reads: list[stores.Access] = reads or []
        self.reads_in: dict[str, list[stores.Access]] = {}
        for r in self.reads:
            self.reads_in.setdefault(r.file, []).append(r)
        self.writes: dict[str, list[stores.Access]] = writes or {}
        if reads:
            self.kinds = {(r.file, r.start, r.end): {SourceKind.store} for r in reads}
        else:
            self.kinds = {at: set(k) for at, k in (kinds or {}).items()}

    def src(self, cls: BugClass) -> list[dict]:
        return stores.source_patterns(self.reads) if self.reads else super().src(cls)

    def sinks(self, cls: BugClass) -> list[dict]:
        return stores.sink_patterns(self.writes[cls.id]) if self.writes else super().sinks(cls)

    def sink_nodes(self, hit: _Hit) -> list[tuple]:
        if not self.writes:
            return super().sink_nodes(hit)
        return [(hit.cls, "sink", w.file, w.start, w.end) for w in self.wrote(hit.cls, hit.sink)]

    def wrote(self, cls: str, at: tuple[str, int, int]) -> list[stores.Access]:
        return _meeting(self.writes.get(cls, []), at)

    def origin(self, hit: _Hit, ctx: tuple) -> tuple | None:
        """A read, when the hit starts at one. Opengrep may report part of it as the
        source (`store.get` of `store.get(k)`, a parameter's name), but a parameter or
        a call result inside a read is a source of its own."""
        path, start, end = hit.origin
        f = self.file(path)
        call = (start, end) in f.calls
        for r in sorted(self.reads_in.get(path, []), key=lambda a: (a.end - a.start, a)):
            inside = r.start <= start and end <= r.end
            own = not call and (start not in f.params or r.shape == "param")
            if (r.start, r.end) == (start, end) or (inside and own):
                return (hit.cls, "source", r.file, r.start, r.end, SourceKind.store.value)
        return super().origin(hit, ctx)

    def run(self) -> None:
        if not self.kinds:
            return
        self.prune()
        self.walk(sorted({path for path, _ in self.near}), real=True)


def _accesses(root: Path, ruleset: RuleSet) -> tuple[list[stores.Access], list[stores.Access]]:
    """The store writes, and the reads some write could have filled."""
    files = opengrep.sources(root, {"python"})
    writes, reads = stores.index(root, files, ruleset.stores) if files else ([], [])
    return writes, [r for r in reads if any(stores.match(w.key, r.key) for w in writes)]


def _second_order(
    root: Path,
    ruleset: RuleSet,
    edges: list[CallEdge],
    opaque: set[str],
    timeout: int,
    kinds: dict,
    accesses: tuple[list[stores.Access], list[stores.Access]] | None = None,
    classes: list[BugClass] | None = None,
    sites: dict[str, dict[str, list[tuple[int, int]]]] | None = None,
) -> tuple[list[Finding], set, int]:
    """Findings through stores, and the walks' unresolved calls and bounds hit.

    Backward, as the call walk is: first which reads of a store some write could have
    filled reach a sink of each class, then, for those reads only, whether a real
    source reaches a write of the same key under that class's sanitizers. A store
    with no tainted write is no source, so most store reads never count. `classes`
    and `sites` replace the ruleset's classes and their sinks (dep_flows)."""
    writes, reads = accesses or _accesses(root, ruleset)
    classes = [
        c
        for c in (ruleset.classes if classes is None else classes)
        if c.language == "python" and SourceKind.store in c.source_kinds
    ]
    if not reads or not classes or not kinds:
        return [], set(), 0
    rwalk = _StoreWalk(root, ruleset, edges, opaque, timeout, classes, reads=reads)
    rwalk.sites = sites
    rwalk.run()
    at = {(r.file, r.start, r.end): r for r in reads}
    found = [(at[src[2:5]], src, sink, steps, a) for src, sink, steps, a in rwalk.chains()]
    unresolved, bounded = set(rwalk.unresolved), len(rwalk.gaps())
    wanted: dict[str, set[stores.Access]] = {}  # pseudo-class id -> writes
    for read, src, *_ in found:
        pairs = {w for w in writes if stores.match(w.key, read.key)}
        wanted.setdefault(f"{src[0]}--store", set()).update(pairs)
    if not wanted:
        return [], unresolved, bounded
    by_id = {c.id: c for c in classes}
    pseudo = [
        by_id[cid.removesuffix("--store")].model_copy(update={"id": cid}) for cid in sorted(wanted)
    ]
    wwalk = _StoreWalk(
        root,
        ruleset,
        edges,
        opaque,
        timeout,
        pseudo,
        writes={cid: sorted(w) for cid, w in wanted.items()},
        kinds=kinds,
    )
    wwalk.run()
    unresolved |= wwalk.unresolved
    bounded += len(wwalk.gaps())
    tainted: dict[tuple[str, stores.Access], tuple] = {}  # (class, write) -> first chain
    for src, sink, steps, a in wwalk.chains():
        cls = by_id[src[0].removesuffix("--store")]
        # A write behind a check that rejects bad values stores only checked ones.
        if guarded(wwalk.guard_repo, steps, cls.cwe):
            continue
        for w in wwalk.wrote(src[0], sink[2:5]):
            tainted.setdefault((cls.id, w), (steps, a))

    out = []
    for read, src, _, steps, assumptions in found:
        cls = by_id[src[0]]
        options = sorted(
            (stores.match(w.key, read.key) != "exact", w)
            for (cid, w) in tainted
            if cid == cls.id and stores.match(w.key, read.key)
        )
        if not options:
            continue
        guess, write = options[0]
        wsteps, wassumptions = tainted[(cls.id, write)]
        flow = [
            *wsteps[:-1],
            wsteps[-1].model_copy(update={"note": f"stored in {write.store} {write.key}"}),
            steps[0].model_copy(update={"note": f"read back from {read.store} {read.key}"}),
            *steps[1:],
        ]
        # Either half may be one step: a source stored as is, a read that is the sink.
        last = len(flow) - 1
        flow = [
            s.model_copy(
                update={
                    "kind": StepKind.source
                    if i == 0
                    else (StepKind.sink if i == last else StepKind.propagate)
                }
            )
            for i, s in enumerate(flow)
        ]
        extra = []
        if guess:
            extra.append(
                Assumption(
                    kind="store-key-match",
                    file=read.file,
                    line=read.line,
                    detail=f"{read.store}: read of {read.key} paired with the write of {write.key}",
                )
            )
        out.append(
            Finding(
                rule=f"{cls.id}.{SourceKind.store.value}",
                cwe=cls.cwe,
                base_severity=cls.base_severity,
                evidence_tier=EvidenceTier.taint_flow,
                source_kind=SourceKind.store,
                flow=flow,
                assumptions=[*wassumptions, *assumptions, *extra],
                message=" ".join(cls.message.split()),
            )
        )
    return out, unresolved, bounded


# ---------------------------------------------------------------------------
# Tool privilege: parameters that reach a sink
# ---------------------------------------------------------------------------


class _PrivilegeWalk(_Walk):
    """Which parameters of some functions reach a sink of any class, through the
    calls they make. No real source is involved: the functions are an agent's tools
    and the model chooses their arguments (rowan2.agents). A parameter travels down
    through arguments, so only the functions and their callees, at any depth, can
    hold it, and the walk follows nothing else."""

    def __init__(self, *args, funcs: set[tuple[str, str]], **kw):
        super().__init__(*args, **kw)
        self.funcs = funcs

    def run(self) -> None:
        self.near = _closure(set(self.funcs), self.down)
        near = [e for e in self.edges if (e.file, e.caller) in self.near]
        followed = [e for e in near if e.callee_file or e.how == "unresolved"]
        self.call_names = _call_names(self.root, followed, self.syntax)
        files = sorted({path for path, _ in self.near})
        if files:
            self.walk(files, real=False)

    def params(self) -> set[tuple]:
        """The parameter nodes of the functions asked about, as entered directly."""
        return {
            node
            for node in self.out
            if node[1] == "param" and (node[2], node[3]) in self.funcs and node[5] == ()
        }


def privileged(
    root: Path,
    ruleset: RuleSet,
    edges: list[CallEdge],
    opaque: set[str],
    timeout: int,
    funcs: set[tuple[str, str]],
    classes: list[BugClass],
) -> tuple[dict[tuple[str, str], tuple[BugClass, list[FlowStep], list]], int]:
    """For each (file, qualname) in `funcs` whose parameter reaches a sink of one of
    `classes`: that class, the flow steps from the parameter to the sink, and the
    assumptions made. One chain per function: the most severe class, then the
    first chain found. With it, the resource bounds the walk hit (for coverage)."""
    if not funcs:
        return {}, 0
    root = Path(root).resolve()
    if isinstance(edges, Demand):
        try:
            edges.down(funcs)
        except LangserverError:  # what was resolved is kept; the rest counts as unresolved
            edges[:] = edges.resolver.edges()
    walk = _PrivilegeWalk(root, ruleset, edges, opaque, timeout, classes, funcs=funcs)
    walk.run()
    out: dict[tuple[str, str], tuple[BugClass, list[FlowStep], list]] = {}
    chains = sorted(
        walk.chains(walk.params()),
        key=lambda c: (-walk.classes[c[0][0]].base_severity.rank, c[0], c[1]),
    )
    for start, _, steps, assumptions in chains:
        key = (start[2], start[3])
        if key not in out:
            out[key] = (walk.classes[start[0]], steps, assumptions)
    return out, len(walk.gaps())


def _closure(start: set, graph: dict) -> set:
    out, todo = set(start), sorted(start)
    while todo:
        for nxt in sorted(graph.get(todo.pop(), set()) - out):
            out.add(nxt)
            todo.append(nxt)
    return out


def _ends(f: Finding) -> tuple:
    a, b = f.flow[0], f.flow[-1]
    return f.rule, a.file, a.line, a.column, b.file, b.line, b.column


def analyze(
    root: Path,
    ruleset: RuleSet,
    edges: list[CallEdge],
    in_file: list[Finding],
    opaque: set[str],
    timeout: int = 600,
    language: str = "python",
    tables: dict[str, dict] | None = None,
    search: Search | None = None,
) -> tuple[list[Finding], Stats]:
    """Findings through calls for the repo at root, leaving out any chain an in-file
    finding already reports (same rule, source and sink). `opaque` is opaque_calls()
    for these edges, and the in-file scan must have run with opaque_sanitizers(opaque).
    `tables` are the resolver's offset tables, for a language other than Python.
    `search` is demand()'s, when the edges came from it."""
    root = Path(root).resolve()
    walk = _Walk(root, ruleset, edges, opaque, timeout, language=language, tables=tables)
    accesses = None
    if search is None:
        files = walk.search()
    else:
        files, accesses = search.files, (search.writes, search.reads)
        walk.kinds = {at: set(k) for at, k in search.kinds.items()}
        walk.bounded |= search.bounded
    stored, unresolved, bounded = [], set(), 0
    if language == "python":  # the store specs are Python's
        # The store walks need only the source search, so they run beside the call walk.
        kinds = {at: set(k) for at, k in walk.kinds.items()}
        with ThreadPoolExecutor(max_workers=1) as pool:
            second = pool.submit(
                _second_order, root, ruleset, edges, opaque, timeout, kinds, accesses
            )
            walk.follow(files)
            stored, unresolved, bounded = second.result()
    else:
        walk.follow(files)
    known = {_ends(f) for f in in_file}
    findings = []
    for f in [*walk.findings(), *stored]:
        if _ends(f) not in known:
            known.add(_ends(f))
            findings.append(f)
    unresolved |= walk.unresolved
    files = tuple(node[2] if len(node) > 2 else "" for node in sorted(walk.gaps(), key=str))
    stats = Stats(len(unresolved), len(files) + bounded, frozenset(unresolved), files)
    return findings, stats


# ---------------------------------------------------------------------------
# Dependency CVEs: untrusted input reaching a vulnerable library function
# ---------------------------------------------------------------------------

# The source kinds an attacker drives, or stored where an attacker could have written.
DEP_SOURCE_KINDS = (
    SourceKind.http_input,
    SourceKind.tool_param,
    SourceKind.llm_output,
    SourceKind.file,
    SourceKind.store,
)

# (source kind, flow steps from the source to the argument, assumptions made)
DepFlow = tuple[SourceKind, list[FlowStep], list[Assumption]]


def dep_flows(
    root: Path,
    ruleset: RuleSet,
    timeout: int,
    search: Search,
    edges: list[CallEdge],
    targets: dict[str, list[CallEdge]],
) -> tuple[dict[str, list[DepFlow]], Stats]:
    """For each library function in `targets` (its qualified name -> the resolved calls
    to it), the chains from a real source, in the same file or across files, or from a
    store read some tainted write could have filled, to any argument of one of those
    calls. The same walks as analyze(), each function a class whose only sinks are the
    arguments of its calls: a parameter that reaches one asks what its callers pass,
    and so on (rowan2.deps). `search` is demand()'s; `edges` every edge resolved since,
    so the opaque calls are worked out again for them. A call whose name cannot be read
    at its site counts in calls_unresolved."""
    root = Path(root).resolve()
    if not targets or not search.kinds:
        return {}, Stats()
    syntax, lines = _SYNTAX["python"], _Lines(root)
    classes, sites, callee_of = [], {}, {}
    unread = set()
    for i, callee in enumerate(sorted(targets)):
        tokens = {t for e in targets[callee] if (t := _token(lines, e, syntax))}
        unread |= {(e.file, e.line, e.col) for e in targets[callee] if not _token(lines, e, syntax)}
        if not tokens:
            continue
        cid = f"dep-call-{i}"
        callee_of[cid] = callee
        sites[cid] = {}
        for e in sorted(targets[callee], key=lambda e: (e.file, e.line, e.col)):
            sites[cid].setdefault(e.file, []).append((e.line, e.col))
        sinks = [
            Sink(id=f"arg-{j}", reason=f"an argument of a call to {callee}", opengrep=p)
            for j, p in enumerate(_arg_sinks(tokens, syntax))
        ]
        # Built without validation: no fixtures, and no sanitizer clears this class.
        classes.append(
            BugClass.model_construct(
                id=cid,
                language="python",
                cwe="CWE-1395",
                base_severity=Severity.medium,
                sink_class=cid,
                source_kinds=list(DEP_SOURCE_KINDS),
                message=f"untrusted input reaches {callee}",
                sinks=sinks,
            )
        )
    if not classes:
        return {}, Stats(len(unread), 0, frozenset(unread))
    opaque = opaque_calls(root, edges, ruleset)
    kinds = {at: set(k) for at, k in search.kinds.items()}
    walk = _Walk(root, ruleset, edges, opaque, timeout, classes)
    walk.sites = sites
    walk.kinds = {at: set(k) for at, k in kinds.items()}
    # The store walks need only the source search, so they run beside the call walk.
    with ThreadPoolExecutor(max_workers=1) as pool:
        second = pool.submit(
            _second_order,
            root,
            ruleset,
            edges,
            opaque,
            timeout,
            kinds,
            (search.writes, search.reads),
            classes,
            sites,
        )
        walk.prune()
        # A source's functions, and the calls' own files for one at module level.
        files = {path for path, _ in walk.near} | {f for s in sites.values() for f in s}
        walk.walk(sorted(files), real=True)
        stored, unresolved, bounded = second.result()
    out: dict[str, list[DepFlow]] = {}
    for src, _, steps, assumptions in walk.chains():
        out.setdefault(callee_of[src[0]], []).append((SourceKind(src[5]), steps, assumptions))
    for f in stored:
        flow = (SourceKind.store, list(f.flow), list(f.assumptions))
        out.setdefault(callee_of[f.rule.split(".")[0]], []).append(flow)
    unresolved |= walk.unresolved | unread
    stats = Stats(len(unresolved), len(walk.gaps()) + bounded, frozenset(unresolved))
    return out, stats


# ---------------------------------------------------------------------------
# Resolution on demand
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Search:
    """What demand() finds before it resolves anything, for analyze() to reuse: the
    files to follow, the real source spans and the bounds hit finding them, and the
    store accesses."""

    files: list[str]
    kinds: dict[tuple[str, int, int], set[SourceKind]]
    bounded: frozenset[tuple]
    writes: list[stores.Access]
    reads: list[stores.Access]


class Demand(list):
    """The call edges of a repo resolved on demand: the calls the walks can follow from
    the functions asked about so far. A walk that starts from functions found later, an
    agent's tools, asks for theirs first (privileged)."""

    def __init__(self, resolver: Resolver):
        super().__init__()
        self.resolver = resolver

    def reach(self, starts: set[tuple[str, str]]) -> None:
        """Resolve the calls _Walk.prune follows from these (file, qualname) functions:
        into every caller, at any depth, and then in every callee of those, at any
        depth. Every call into a caller is resolved, so the callers found are all of
        them, as with every call resolved."""
        up, todo = set(starts), set(starts)
        while todo:
            todo = {(e.file, e.caller) for e in self.resolver.calls_to(todo)} - up
            up |= todo
        self.down(up)

    def down(self, funcs: set[tuple[str, str]]) -> None:
        """Resolve the calls made in these functions and in their callees, at any depth."""
        near, todo = set(funcs), set(funcs)
        while todo:
            called = self.resolver.calls_in(todo)
            todo = {(e.callee_file, e.callee) for e in called if e.callee_file and e.callee}
            todo -= near
            near |= todo
        self[:] = self.resolver.edges()


def demand(
    root: Path, ruleset: RuleSet, resolver: Resolver, timeout: int = 600
) -> tuple[Demand, Search]:
    """Find the real sources and the store reads first, then resolve only the calls the
    walks follow from them (Demand.reach). Pass the Search to analyze(). Every call the
    walks follow gets the edges it gets in a whole-repo run, so every repo function a
    walk may enter is in opaque_calls() for these edges. That set can hold a few names
    more than a whole run's: a name whose other calls, never resolved, go into a library
    (on vllm, 3 of 857 names; settling them would take 9,000 more calls resolved)."""
    root = Path(root).resolve()
    walk = _Walk(root, ruleset, [], set(), timeout)
    files = walk.search()
    writes, reads = _accesses(root, ruleset)
    starts = set()
    for path, start, _ in [*sorted(walk.kinds), *((r.file, r.start, r.end) for r in reads)]:
        qualname = walk.file(path).enclosing(start)
        if qualname:
            starts.add((path, qualname))
    edges = Demand(resolver)
    edges.reach(starts)
    return edges, Search(files, walk.kinds, frozenset(walk.bounded), writes, reads)


_JS_CALL = re.compile(rb"[A-Za-z_$][A-Za-z0-9_$]*\s*\(")
_JS_KEYWORDS = frozenset(
    b"if for while switch catch return function typeof await yield new else do with".split()
)


def count_calls(root: Path, files: list[str]) -> int:
    """Every call in the files (opengrep.sources()): what goes unfollowed when the
    resolver cannot run, or for Java and Kotlin, has none. A file in any language but
    Python is counted without a parser, so by its name tokens followed by a
    parenthesis: close, not exact."""
    n = 0
    for rel in files:
        data = opengrep.read_source(root / rel, root)
        if data is None:
            continue
        if not rel.endswith(".py"):
            names = (m.split()[0].rstrip(b"(") for m in _JS_CALL.findall(data))
            n += sum(name not in _JS_KEYWORDS for name in names)
            continue
        tree = opengrep.parse_python(data)
        if tree is None:
            continue
        n += sum(isinstance(node, ast.Call) for node in ast.walk(tree))
    return n
