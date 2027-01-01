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
from rowan2.guards import Repo, _Foreign, guarded
from rowan2.resolve_py import (
    CallEdge,
    LangserverError,
    Resolver,
    _cache_dir,
    _dotted,
    _module_name,
    _table_of,
    _unsubscript,
    run_target,
)
from rowan2.rules import (
    OPENGREP_LANGUAGES,
    PROPAGATORS,
    TAINT_OPTIONS,
    BugClass,
    RuleSet,
    Sink,
    _NoAliasDumper,
)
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
# whose result reaches the return, so the work grows fast with depth. Three levels is
# the usual shape of a model client: a service calls chat(), which hands the request to
# a backend function, whose reply is the source. Deeper ones count in bounds_hit.
MAX_NEST = 3
# A call with more guessed targets than this (overrides, or a Go interface's
# implementations) is a plugin point. The walk still goes back from a sink in any one
# of them to the call, one edge each, but does not walk into all of their return
# values when the call's result reaches a sink: that is where the work grew, and it
# counts once in bounds_hit instead.
MAX_TARGETS = 8
# A Python field-write summary of a call is the union over every target of the call
# (_PyFields.written). It reads syntax trees and runs no Opengrep, so its cap is wider
# than MAX_TARGETS; past it the call may write any field.
MAX_WRITE_TARGETS = 32
# Opengrep runs going at once, across the walks running side by side (analyze) and the
# rule groups of a round (_Walk.ask_all). Each can take about a gigabyte on a large
# repo, which bounds this more than the cores do.
PARALLEL_RUNS = 6
_SLOTS = threading.BoundedSemaphore(PARALLEL_RUNS)


def set_parallel_runs(n: int) -> None:
    """Set how many Opengrep runs may go at once (see --jobs, issue #29).

    Call before a scan: the pool size is read when a walk starts, and the
    semaphore is swapped for the next round. Changing it mid-scan is not
    supported (a round already holding the old semaphore keeps it).
    """
    if n < 1:
        raise ValueError(f"parallel runs must be at least 1, got {n}")
    global PARALLEL_RUNS, _SLOTS
    PARALLEL_RUNS = n
    _SLOTS = threading.BoundedSemaphore(n)


# Database and ORM reads, as sanitizers for the questions "what reaches this function's
# return value?" and "what reaches this call's argument?". A record fetched by an
# attacker-supplied key, as in `get_job_by_id(job_id)`, is the database's data, not the attacker's: the key picks
# a row, it does not write one. What an attacker stored earlier is a different taint
# ("store") with its own sources. Without this, Opengrep's argument-to-result
# pass-through marks every lookup helper as returning its parameter. The receiver must
# look like a database handle (the SQL sink's own test), and Session.get only counts with
# a model class first, so an HTTP session's get(url), whose response the caller of a
# fetch helper does control, still passes through. Django's create methods return an
# object built from their arguments, so they are not reads.
_DB_HANDLE = (
    r"(?i)^((.*[._])?(c|cur|cursor|cnx|con|conn|connection|db|database|engine|session"
    r"|sess|tx|txn|transaction|jdbctemplate|jdbc|namedparameterjdbctemplate|jdbcclient"
    r"|entitymanager)|.*\.cursor\(\))$"
)
_DB_READ_METHODS = (
    "execute",
    "exec",  # SQLModel's Session.exec
    "scalar",
    "scalars",
    "query",
    "queryForObject",
    "queryForList",
    "queryForMap",
    "queryForRowSet",
    "queryForStream",
    "getReference",
    "fetchone",
    "fetchall",
    "fetchmany",
    "fetch",
    "fetchrow",
    "fetchval",
)


_DB_GET = {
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
}
# A cache read by key, as in `self._cache.get(key)`, is the same: the key picks an
# entry. One argument only, since get(key, default) hands the default back on a miss.
_CACHE_GET = {
    "patterns": [
        {"pattern": "$C.get($K)"},
        {"metavariable-regex": {"metavariable": "$C", "regex": r"(?i)^(.*[._])?_?cache$"}},
    ]
}
_DJANGO_READS = {
    "patterns": [
        {"pattern": "$M.objects.$F(...)"},
        {
            "metavariable-regex": {
                "metavariable": "$F",
                "regex": r"^a?(get|filter|exclude|all|first|last|values|values_list|in_bulk)$",
            }
        },
    ]
}


def _db_reads(asked: frozenset[str] = frozenset(), exact: bool = False) -> tuple[dict, ...]:
    """The database reads as sanitizer patterns. For an argument question the calls
    asked about are left out, since a repo wrapper such as `db.query(name)` is what the
    question follows, and `exact` keeps the asked argument nested inside a read, as
    `session.execute(apply_owner(stmt, owner))` (opaque_sanitizers)."""
    methods = [m for m in _DB_READ_METHODS if m not in asked]
    out = []
    if methods:
        either = {"pattern-either": [{"pattern": f"$DB.{m}(...)"} for m in methods]}
        handle = {"metavariable-regex": {"metavariable": "$DB", "regex": _DB_HANDLE}}
        out.append({"patterns": [either, handle]})
    if "get" not in asked:
        out += [_DB_GET, _CACHE_GET]
    out.append(_DJANGO_READS)
    return tuple({**p, "exact": True} if exact else p for p in out)


_DB_READS = _db_reads()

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
            # through a dispatch table (rowan2.resolve_py): `T[k](...)`, `T.get(k)(...)`,
            # `$N` the table's first name, as its call edge reads it
            "$N[$I](..., $A, ...)",
            "$N.get(...)(..., $A, ...)",
            "$N.$T[$I](..., $A, ...)",
            "$N.$T.get(...)(..., $A, ...)",
            # through `getattr(obj, name)(...)`
            "$N(..., ...)(..., $A, ...)",
            "$N(..., ...)(..., $K=$A, ...)",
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
        args=(
            "$N(..., $A, ...)",
            "$O.$N(..., $A, ...)",
            "new $N(..., $A, ...)",
            "new $O.$N(..., $A, ...)",
        ),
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

_JAVA_BUILTIN_METHODS = frozenset(
    {
        "toString",
        "equals",
        "hashCode",
        "getClass",
        "get",
        "set",
        "put",
        "putIfAbsent",
        "computeIfAbsent",
        "add",
        "addAll",
        "remove",
        "contains",
        "containsKey",
        "containsValue",
        "isEmpty",
        "size",
        "length",
        "charAt",
        "substring",
        "trim",
        "strip",
        "split",
        "replace",
        "replaceAll",
        "toLowerCase",
        "toUpperCase",
        "startsWith",
        "endsWith",
        "indexOf",
        "lastIndexOf",
        "format",
        "formatted",
        "valueOf",
        "join",
        "map",
        "flatMap",
        "filter",
        "collect",
        "toList",
        "toArray",
        "forEach",
        "stream",
        "orElse",
        "orElseGet",
        "orElseThrow",
        "isPresent",
        "append",
        "clear",
        "keys",
        "values",
        "entrySet",
        "keySet",
        "of",
        "copyOf",
    }
)
_KOTLIN_BUILTIN_METHODS = _JAVA_BUILTIN_METHODS | frozenset(
    {
        "let",
        "also",
        "apply",
        "run",
        "with",
        "takeIf",
        "takeUnless",
        "toInt",
        "toLong",
        "toDouble",
        "toFloat",
        "toBoolean",
        "orEmpty",
        "isNullOrBlank",
        "isNullOrEmpty",
        "isBlank",
        "isNotBlank",
        "lowercase",
        "uppercase",
        "trimIndent",
        "plus",
        "minus",
        "first",
        "last",
        "firstOrNull",
        "lastOrNull",
        "single",
        "singleOrNull",
        "associate",
        "associateBy",
        "groupBy",
        "joinToString",
        "getOrDefault",
        "getOrNull",
        "mapNotNull",
        "filterNotNull",
        "toMutableList",
        "toMutableMap",
        "toSet",
    }
)

_SYNTAX["java"] = _Syntax(
    languages=OPENGREP_LANGUAGES["java"],
    params={
        "patterns": [
            {
                "pattern-either": [
                    {"pattern": "$R $F(..., $T $P, ...) { ... }"},
                    {"pattern": "$R $F(..., $T... $P) { ... }"},
                    {"pattern": "$F(..., $T $P, ...) { ... }"},
                    {"pattern": "$F(..., $T... $P) { ... }"},
                    {"pattern": "(..., $T $P, ...) -> $BODY"},
                    {"pattern": "$P -> $BODY"},
                ]
            },
            {"focus-metavariable": "$P"},
        ]
    },
    defs=("$R $H(...) { ... }", "$H(...) { ... }"),
    args=(
        "$N(..., $A, ...)",
        "$O.$N(..., $A, ...)",
        "new $N(..., $A, ...)",
        "new $O.$N(..., $A, ...)",
    ),
    calls=("$N(...)", "$O.$N(...)"),
    ident=re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*"),
    words=(re.compile(rb"[A-Za-z0-9_$]+"),),
    ctor="<init>",
    builtin_methods=_JAVA_BUILTIN_METHODS,
    returns=(({"pattern": "return $X;"},),),
    strict_opaque=True,
    guessed_receivers=True,
    name_match="matched by method name, not by receiver type",
)

_SYNTAX["kotlin"] = _Syntax(
    languages=OPENGREP_LANGUAGES["kotlin"],
    params={
        "patterns": [
            {
                "pattern-either": [
                    {"pattern": "fun $F(..., $P: $T, ...) { ... }"},
                    {"pattern": "fun $F(..., $P: $T, ...): $R { ... }"},
                    {"pattern": "fun $F(..., $P: $T, ...) = $BODY"},
                    {"pattern": "fun $F(..., $P: $T, ...): $R = $BODY"},
                    {"pattern": "fun $F(..., vararg $P: $T, ...) { ... }"},
                    {"pattern": "fun $F(..., vararg $P: $T, ...): $R { ... }"},
                ]
            },
            {"focus-metavariable": "$P"},
        ]
    },
    defs=(
        "fun $H(...) { ... }",
        "fun $H(...): $R { ... }",
        "fun $H(...) = $BODY",
        "fun $H(...): $R = $BODY",
    ),
    args=(
        "$N(..., $A, ...)",
        "$O.$N(..., $A, ...)",
        "$N(..., $K = $A, ...)",
        "$O.$N(..., $K = $A, ...)",
    ),
    calls=("$N(...)", "$O.$N(...)"),
    ident=re.compile(r"[A-Za-z_][A-Za-z0-9_]*"),
    words=(re.compile(rb"[A-Za-z0-9_]+"),),
    ctor="<init>",
    builtin_methods=_KOTLIN_BUILTIN_METHODS,
    returns=(
        ({"pattern": "return $X"},),
        ({"pattern": "fun $H(...) = $X"},),
        ({"pattern": "fun $H(...): $R = $X"},),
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


def _field_sinks(names: set[str], language: str = "go") -> list[dict]:
    """The values Go struct literals or JS/TS object literals give these fields, as sinks."""
    pattern = (
        "{ ..., $K: $V, ... }"
        if language in ("typescript", "javascript")
        else "$T{..., $K: $V, ...}"
    )
    head = [{"pattern": pattern}]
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


_JVM_LANGUAGES = ("java", "kotlin")


def _file_lang(rel: str, language: str) -> str:
    if language == "jvm":
        return "kotlin" if rel.endswith(opengrep.EXTENSIONS["kotlin"]) else "java"
    return language


def _rule(
    rule_id: str,
    cls: BugClass,
    sources: list,
    sinks: list,
    ruleset: RuleSet,
    opaque: set[str],
    extra: tuple[dict, ...] = (),
    opaque_args: set[str] = frozenset(),
    asked: set[str] = frozenset(),
    in_args: set[str] = frozenset(),
    language: str | None = None,
) -> dict:
    lang = language or cls.language
    syntax = _SYNTAX[lang]
    sanitizers = sorted(
        (s for s in ruleset.sanitizers if s.language == lang and cls.sink_class in s.clears),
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
        "options": dict(TAINT_OPTIONS),
    }
    patterns = [*(s.opengrep for s in sanitizers), *opaque_sanitizers(opaque, lang)]
    patterns += _opaque_arg_sanitizers(opaque_args, syntax, asked, in_args)
    patterns += extra
    if patterns:
        rule["pattern-sanitizers"] = patterns
    if lang in PROPAGATORS:
        rule["pattern-propagators"] = [dict(p) for p in PROPAGATORS[lang]]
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
        # A search rule takes no taint options: by-side-effect (Go's decoding sources
        # set it) and exact (sources whose call's own arguments are not tainted).
        patterns = [
            {k: v for k, v in s.opengrep.items() if k not in ("by-side-effect", "exact")}
            for s in sorted(ruleset.sources, key=lambda s: s.id)
            if s.language == language and s.kind == kind
        ]
        if not patterns:
            continue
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
    mapping: Span | None = None  # the first `**m`, which binds every parameter left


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
    _nested: dict[str, set[str]] | None = None  # qualname -> immediate nested functions

    def enclosing(self, start: int) -> str | None:
        """The qualname of the innermost function around an offset."""
        inside = [(e - s, q) for s, e, q in self.spans if s <= start < e]
        return min(inside)[1] if inside else None

    def nested(self, qualname: str) -> set[str]:
        """The immediate lexically nested functions declared inside `qualname`."""
        if self._nested is None:
            self._nested = {}
            ordered = sorted(self.spans, key=lambda item: (item[0], -(item[1] - item[0])))
            stack: list[tuple[int, str]] = []
            for s, e, q in ordered:
                while stack and stack[-1][0] <= s:
                    stack.pop()
                if stack and e <= stack[-1][0]:
                    parent = stack[-1][1]
                    if parent != q:
                        self._nested.setdefault(parent, set()).add(q)
                stack.append((e, q))
        return self._nested.get(qualname, set())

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
            decs = {d.id for d in node.decorator_list if isinstance(d, ast.Name)}
            cls = stack[-1][0] if stack and not stack[-1][1] else None
            is_classmethod = cls is not None and "classmethod" in decs
            static = "staticmethod" in decs or is_classmethod
            pos = (a.posonlyargs + a.args)[1 if is_classmethod else 0 :]
            fn = _Func(
                q,
                node.name,
                node.lineno,
                cls,
                static,
                [p.arg for p in pos],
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
                table = _table_of(f)
                if table:  # `T[k](...)` or `T.get(k)(...)`: named by T's first part
                    token = table[0]
                elif (
                    isinstance(f, ast.Call)
                    and isinstance(f.func, ast.Name)
                    and f.func.id == "getattr"
                ):
                    token = "getattr"  # noqa: S105
            positional = node.args
            target = run_target(node)
            if target is not None:
                # A call of the callable it is handed (resolve_py.RUNNERS): keyed at the
                # callable's name, where its edge is, with the arguments after it.
                if isinstance(target, ast.Attribute):
                    line = target.end_lineno or target.lineno
                    col = (target.end_col_offset or 0) - len(target.attr.encode("utf-8"))
                    key = line, char_col(line, col)
                    receiver = target.value.id if isinstance(target.value, ast.Name) else None
                else:
                    key, receiver = (
                        (target.lineno, char_col(target.lineno, target.col_offset)),
                        None,
                    )
                positional = node.args[node.args.index(target) + 1 :]
            args = [None if isinstance(x, ast.Starred) else span(x) for x in positional]
            keywords = {k.arg: span(k.value) for k in node.keywords if k.arg}
            star = None in args or any(k.arg is None for k in node.keywords)
            # `**m` whole, stars included, as Opengrep's `$N(..., $A, ...)` reports it
            mapping = next((span(k) for k in node.keywords if k.arg is None), None)
            call = _Call(span(node), key, token, receiver, args, keywords, star, mapping)
            out.calls[call.span] = call
            out.by_key.setdefault(key, call)
            for a in [*args, *keywords.values(), mapping]:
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
    return call.keywords.get(name) or call.mapping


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
    # Go lists qualnames; the TypeScript extractor lists [qualname, rest parameter] pairs.
    variadic = {v if isinstance(v, str) else v[0] for v in data.get("variadic", ())}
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
    for cstart, cend, kw, astart, aend in data.get("call_keywords", ()):
        call = out.calls.get((cstart, cend))
        if call is not None:
            span = (astart, aend)
            call.keywords[kw] = span
            out.owners[span] = call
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


def _trace_span(root: Path, loc: dict, texts: dict[str, bytes], done: dict) -> tuple[str, int, int]:
    """(file, start, end) of a trace location, with its parentheses made whole."""
    return opengrep.repair_py_span(root, loc, texts, done)


@dataclass(frozen=True)
class _Hit:
    cls: str
    origin: tuple[str, int, int]  # file, start, end
    sink: tuple[str, int, int]
    steps: tuple[FlowStep, ...]


_RUN_JOBS = threading.local()


def _run(binary: str, root: Path, files: list[str], rules: list[dict], timeout: int, jobs: int = 1):
    """(taint hits, real source spans -> kinds) for these rules, or None when a run timed
    out or failed (opengrep.OpengrepRunError).
    The files go in batches that fit on a command line (opengrep._batches), all within
    the one timeout. Each file's answer saved by an earlier scan (Answers) is taken
    instead, so after an edit only the edited files run: Opengrep's taint is in-file,
    so a file's answer does not depend on the others run with it."""
    text = yaml.dump({"rules": rules}, Dumper=_NoAliasDumper, sort_keys=True, width=1000)
    saved = _ANSWERS.get(root)
    prev_jobs = getattr(_RUN_JOBS, "value", 1)
    _RUN_JOBS.value = jobs
    try:
        if saved is None:
            return _run_opengrep(binary, root, files, text, timeout)
        keys = saved.file_keys(binary, files, text)
        hits: list[_Hit] = []
        kinds: dict[tuple[str, int, int], set[SourceKind]] = {}
        misses = []
        for rel in files:
            got = saved.get(keys[rel]) if keys[rel] else None
            if got is None:
                misses.append(rel)
            else:
                hits += got[0]
                for at, ks in got[1].items():
                    kinds.setdefault(at, set()).update(ks)
        if misses:
            got = _run_opengrep(binary, root, misses, text, timeout)
            if got is None:
                return None
            for rel in misses:
                if keys[rel]:
                    saved.put(keys[rel], _file_answer(got, rel))
            hits += got[0]
            for at, ks in got[1].items():
                kinds.setdefault(at, set()).update(ks)
        return sorted(hits, key=lambda h: (h.cls, h.sink, h.origin)), kinds
    finally:
        _RUN_JOBS.value = prev_jobs


def _file_answer(answer, rel: str):
    """The part of a run's (hits, kinds) found in the file `rel`."""
    hits, kinds = answer
    return (
        [h for h in hits if h.sink[0] == rel],
        {at: ks for at, ks in kinds.items() if at[0] == rel},
    )


def _run_opengrep(binary: str, root: Path, files: list[str], text: str, timeout: int):
    jobs = getattr(_RUN_JOBS, "value", 1)
    results = []
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix="rowan2_xf_") as tmp:
        rules_file = Path(tmp) / "rules.yaml"
        rules_file.write_text(text, encoding="utf-8")
        for batch in opengrep._batches(files):
            left = deadline - time.monotonic()
            try:
                out = (
                    opengrep._run(binary, rules_file, root, batch, left, jobs) if left > 0 else None
                )
            except (subprocess.TimeoutExpired, opengrep.OpengrepRunError):
                out = None
            if out is None:
                return None
            results += out.get("results", [])
    hits, kinds = [], {}
    seen_sinks: set[tuple[str, str]] = set()
    texts: dict[str, bytes] = {}  # the files read for _trace_span, and its answers
    spans: dict[tuple[str, int, int], tuple[str, int, int]] = {}
    for r in results:
        meta = r["extra"]["metadata"]
        if "rowan_kind" in meta:
            at = (r["path"], r["start"]["offset"], r["end"]["offset"])
            kinds.setdefault(at, set()).add(SourceKind(meta["rowan_kind"]))
            continue
        if "rowan_sink_cls" in meta:
            cls_id = meta["rowan_sink_cls"]
            key = (cls_id, r["path"])
            if key not in seen_sinks:
                seen_sinks.add(key)
                at = (r["path"], 0, 0)
                hits.append(_Hit(cls_id, at, at, ()))
            continue
        trace = r["extra"].get("dataflow_trace")
        origin_loc, sink_loc, steps = (
            opengrep.parse_trace(trace, root, texts, spans) if trace else (None, None, [])
        )
        if origin_loc is None or sink_loc is None:
            continue
        origin = _trace_span(root, origin_loc, texts, spans)
        sink = _trace_span(root, sink_loc, texts, spans)
        if origin[0] == sink[0] and origin[1:] != sink[1:]:
            # a call source also matches the very call whose argument is the sink
            if origin[1] <= sink[1] and sink[2] <= origin[2]:
                continue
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

ANSWERS_FORMAT = 2  # 2: one answer per file
_CODE = opengrep._source_hash(Path(__file__), Path(opengrep.__file__))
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

    def file_keys(self, binary: str, files: list[str], rules: str) -> dict[str, str | None]:
        """Each file's key for a run of these rules: the rules and code hashed once,
        then the file's path and bytes. None for all when the binary cannot be read."""
        try:
            st = os.stat(binary)
        except OSError:
            return dict.fromkeys(files)
        h = hashlib.sha256(f"{ANSWERS_FORMAT}\0{_CODE}\0{binary}\0{st.st_size}\0".encode())
        h.update(f"{st.st_mtime_ns}\0{len(rules)}\0".encode() + rules.encode())
        keys: dict[str, str | None] = {}
        for rel in files:
            with self.lock:
                digest = self.hashes.get(rel)
            if digest is None:
                data = opengrep.read_source(self.root / rel, self.root)
                digest = "-" if data is None else hashlib.sha256(data).hexdigest()
                with self.lock:
                    self.hashes[rel] = digest
            one = h.copy()
            one.update(f"\0{rel}\0{digest}".encode())
            keys[rel] = one.hexdigest()
        return keys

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
        text = "".join(f"{key}\t{line}\n" for key, line in sorted(self.used.items()))
        opengrep._write_cache(self.store, text)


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


# A run that hits the time limit drops the step it was for, which can be a whole round
# (issue #121: on a slower host round 0 timed out and a scan found 3 of 13 flows). Stats
# counts it once in bounds_hit, where it looks like a depth bound, so it is counted
# here too, by scan root and the walk's language, while a scan of the root counts them.
_TIMED_OUT: dict[Path, dict[str, int]] = {}
_TIMED_OUT_LOCK = threading.Lock()


@contextlib.contextmanager
def counting_timeouts(root: Path):
    """Within this, each cross-file Opengrep run over root that hits the time limit
    counts in the dict yielded, under the language of the walk that asked."""
    root = Path(root).resolve()
    if root in _TIMED_OUT:  # a scan of root already counts them
        yield _TIMED_OUT[root]
        return
    _TIMED_OUT[root] = counts = {}
    try:
        yield counts
    finally:
        del _TIMED_OUT[root]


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
            newline_exts = (
                *opengrep.EXTENSIONS["go"],
                *opengrep.EXTENSIONS["java"],
                *opengrep.EXTENSIONS["kotlin"],
            )
            breaks = _GO_LINES if rel.endswith(newline_exts) else breaks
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
    (strict_opaque) every unresolved call counts against its name. So does a Python
    call on a parameter annotated with a class from outside the repo
    (_library_typed_calls): Pyright cannot resolve it when the library is not
    installed where Rowan runs, but it is not the repo's function.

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
    unresolved: dict[str, set[tuple[int, str]]] = {}  # file -> {(line, name)}
    for e in edges:
        token = _token(lines, e, syntax)
        if e.how == "unresolved" and token not in syntax.builtin_methods:
            if syntax.strict_opaque and token:
                other.add(token)
            elif token:
                unresolved.setdefault(e.file, set()).add((e.line, token))
            continue
        ctor = e.callee is not None and e.callee.endswith("." + syntax.ctor)
        if e.callee_file and e.callee_line and not ctor and syntax.ctor != "<init>":
            ctor = lines(e.callee_file, e.callee_line).lstrip().startswith("class ")
        guess = e.how == "name-match" and token in sink_words
        if token:
            (repo if e.callee_file and not ctor and not guess else other).add(token)
    opaque = repo - other
    if language == "python":
        # Only the unresolved calls by a name that would be opaque can change it.
        sites = {
            f: hits
            for f, calls in unresolved.items()
            if (hits := {c for c in calls if c[1] in opaque})
        }
        if sites:
            opaque -= _library_typed_calls(Path(root).resolve(), sites)
    return opaque


def _annotated_class(ann: ast.AST | None) -> ast.AST | None:
    """The class an annotation names: X in `X`, `X | None`, `Optional[X]` and
    `Annotated[X, ...]`."""
    if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
        sides = [
            s
            for s in (ann.left, ann.right)
            if not (isinstance(s, ast.Constant) and s.value is None)
        ]
        return _annotated_class(sides[0]) if len(sides) == 1 else None
    if isinstance(ann, ast.Subscript):
        if (_dotted(ann.value) or [""])[-1] not in ("Optional", "Annotated"):
            return None
        inner = ann.slice.elts[:1] if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        return _annotated_class(inner[0]) if inner else None
    return ann if isinstance(ann, (ast.Name, ast.Attribute)) else None


def _library_typed_calls(root: Path, sites: dict[str, set[tuple[int, str]]]) -> set[str]:
    """The method names, among these unresolved Python call sites (file -> {(line,
    name)}), called on a parameter whose annotation is a class imported from outside
    the repo, as `archive.read()` on `archive: UploadFile` from fastapi, or on a
    name imported from outside the repo, as `ollama.chat(...)` after `import ollama`.
    The annotation or the import says whose method it is even when Pyright cannot
    find the library. Without this, a repo method that happens to be called `read`
    made every `.read()` a call into the repo, whose result does not carry its
    receiver's taint, and the upload never reached a sink."""
    # Every dotted suffix of a repo module's path: a src/ layout imports by one. The
    # root's own name comes first, for a scan pointed at the package folder itself.
    in_repo = set()
    for f in opengrep.sources(root, {"python"}):
        parts = [root.name, *_module_name(Path(f)).split(".")]
        in_repo.update(".".join(parts[i:]) for i in range(len(parts)))

    def outside(mod: stores._Module, parts: list[str] | None) -> bool:
        """True for a dotted name that starts at an import from outside the repo."""
        if not parts or parts[0] in mod.defs or parts[0] not in mod.imports:
            return False
        target = [*mod.imports[parts[0]].split("."), *parts[1:]]
        return not any(".".join(target[:i]) in in_repo for i in range(1, len(target) + 1))

    out = set()
    for rel, wanted in sorted(sites.items()):
        mod = stores._parse(root, rel)
        if mod is None:
            continue
        for func, _ in stores._functions(mod.tree):
            params = (*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs)
            names = {p.arg for p in params}
            typed = {p.arg for p in params if outside(mod, _dotted(_annotated_class(p.annotation)))}
            body_nodes = list(stores._body_nodes(func))
            local_names = set(names)
            for node in body_nodes:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            local_names.add(target.id)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    local_names.add(node.target.id)
                elif isinstance(node, (ast.With, ast.AsyncWith)):
                    for item in node.items:
                        if isinstance(item.optional_vars, ast.Name):
                            local_names.add(item.optional_vars.id)
            external = set(typed)

            def _expr_outside(
                expr: ast.AST | None, _mod=mod, _local=local_names, _ext=external
            ) -> bool:
                while isinstance(expr, (ast.Await, ast.Call, ast.Subscript)):
                    expr = expr.func if isinstance(expr, ast.Call) else expr.value
                parts = _dotted(expr)
                if not parts:
                    return False
                if parts[0] in _ext:
                    return True
                return parts[0] not in _local and outside(_mod, parts)

            changed = True
            while changed:
                changed = False
                for node in body_nodes:
                    if isinstance(node, ast.Assign) and _expr_outside(node.value):
                        for target in node.targets:
                            if isinstance(target, ast.Name) and target.id not in external:
                                external.add(target.id)
                                changed = True
                    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                        if node.target.id not in external and (
                            outside(mod, _dotted(_annotated_class(node.annotation)))
                            or (node.value is not None and _expr_outside(node.value))
                        ):
                            external.add(node.target.id)
                            changed = True
                    elif isinstance(node, (ast.With, ast.AsyncWith)):
                        for item in node.items:
                            if (
                                isinstance(item.optional_vars, ast.Name)
                                and item.optional_vars.id not in external
                                and _expr_outside(item.context_expr)
                            ):
                                external.add(item.optional_vars.id)
                                changed = True
            for node in body_nodes:
                if not (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and (node.func.end_lineno, node.func.attr) in wanted
                ):
                    continue
                receiver = _dotted(node.func.value)
                if not receiver:
                    continue
                if receiver[0] in external or (
                    receiver[0] not in local_names and outside(mod, receiver)
                ):
                    out.add(node.func.attr)
    return out


def opaque_sanitizers(opaque: set[str], language: str = "python") -> list[dict]:
    """Sanitizer patterns that stop these calls passing taint from their arguments to
    their result. `exact` clears the call's result only: without it Opengrep clears
    everything inside the call too, so a sink in its arguments, such as the argument
    an argument question asks about or `log(cursor.execute(sql))`, would go unseen."""
    return [{**p, "exact": True} for p in _calls(opaque, _SYNTAX[language])]


def _opaque_arg_sanitizers(
    names: set[str],
    syntax: _Syntax,
    asked: set[str] = frozenset(),
    in_args: set[str] = frozenset(),
) -> list[dict]:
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
    through. A call without arguments, as in `get_model(name.String())`, is cleared.
    So is a call to one of these repo functions (`in_args`, those called in an
    argument) with no call asked about in it, as in `create(url, build_input(prompt))`
    (issue #13): it holds no argument sink, and its result is a source of its own, so
    create's result does not carry it as well."""
    head = [{"pattern-either": [{"pattern": c} for c in (*syntax.args, "$A.$N(...)")]}]
    out = []
    for p in _by_name(names, "$N", head, [{"focus-metavariable": "$A"}]):
        out.append({"patterns": [*p["patterns"], _NOT_A_CALL_WITH_ARGS], "exact": True})
        # The asked names are one regex that cannot be split, so a longer list than a
        # chunk leaves these calls as they were.
        inner = sorted(in_args) if len(asked) <= CHUNK else []
        for i in range(0, len(inner), CHUNK):
            only = _repo_call_only(inner[i : i + CHUNK], asked)
            out.append({"patterns": [*p["patterns"], *only], "exact": True})
    return out


# A name called as the start of an argument: `build` in `create(url, build(x))`.
_ARG_CALL = re.compile(rb"[(,]\s*(?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _repo_call_only(names: list[str], asked: set[str]) -> list[dict]:
    """$A is one call by one of these names (`build(x)`, `self.build(x)`), with no call
    by an asked name inside it."""
    alt = "|".join(re.escape(n) for n in names)
    out = [
        {
            "metavariable-regex": {
                "metavariable": "$A",
                "regex": rf"^(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:{alt})\s*\([\s\S]*\)\s*$",
            }
        }
    ]
    if asked:
        no = "|".join(re.escape(n) for n in sorted(asked))
        out.append(
            {
                "metavariable-regex": {
                    "metavariable": "$A",
                    "regex": rf"^(?![\s\S]*\b(?:{no})\s*\()",
                }
            }
        )
    return out


# Text that is not a call with an argument: no "(" followed, after any space, by
# something other than ")", or a last character other than ")".
_NOT_A_CALL_WITH_ARGS = {
    "metavariable-regex": {
        "metavariable": "$A",
        "regex": r"^(?:(?![\s\S]*\(\s*[^\s)])|[\s\S]*[^\s)]\s*$)",
    }
}


# ---------------------------------------------------------------------------
# Object fields (Python)
# ---------------------------------------------------------------------------
#
# Opengrep taints a whole object when one of its fields is tainted, and a field read of
# a tainted object as tainted as the object. So after `cfg = Config(handle=name,
# endpoint="")`, a sink on `cfg.endpoint` two calls on reads as if name reached it. The
# walk follows the one field F instead (the last element of its param, arg and result
# nodes), where that is sound:
#
# * Where the object reaches a sink, as a parameter or a name assigned straight from a
#   call's result: the sink's value is the object itself (F asked by the node after it)
#   or its `.F`, or every use of it reads F alone or hands it to a repo call whose
#   result the walk follows on its own (_PyFields._read). The name is never assigned
#   from a value that uses it.
# * No function the object passes through may write F (_PyFields.written): a summary of
#   the fields a function may write on each parameter, directly or in the calls it
#   hands it to, resolved as the walk resolves calls, as the union over every target of
#   a call with overrides. An unresolved or library call, setattr or delattr with a
#   name that is not a literal, a dunder such as __dict__, more than MAX_WRITE_TARGETS
#   targets, or the object returned, stored or handed anywhere else may write any field.
#   A field's own value changed in place or handed on (`o.F.append(x)`, `g(o.F)`)
#   counts as a write of F.
# * A constructor whose keywords are its fields (a pydantic model, a dataclass or attrs
#   class, or a plain __init__ that only does self.x = x) gives F its keyword's value, and
#   a field left out its default, unless a validator, an alias, a default factory or a
#   property may make it something else (_PyFields.model).
# * F is no property of any repo class, which may compute it from other fields. A
#   library class's computed attributes, and __getattr__ or __setattr__ of a class
#   other than the one a constructor builds, are not known.
#
# Anything else is followed whole, as before. A request body bound to a model is a real
# source, so every field of it stays tainted.

_Writes = frozenset[str] | None  # the fields a use may write; None: any field
_ALIASES = 3  # how many local names deep a value is followed (`u = o.F; v = u`)
_SUMMARY_DEPTH = 40  # calls deep a write summary follows the object, under the stack limit
# Builtins that change nothing on the object handed to them.
_PURE = frozenset(
    {"isinstance", "issubclass", "hasattr", "len", "str", "repr", "id", "type", "bool"}
    | {"hash", "callable", "print", "format"}
)
_DICT_READS = frozenset(("get", "keys", "values", "items", "copy", "__contains__"))
_MODEL_READS = frozenset(("model_dump", "model_dump_json", "dict", "json"))  # pydantic's
# Methods of values that cannot change, as the resolver names them: calling one changes
# nothing, whatever it is called on.
_IMMUTABLE = tuple(f"builtins.{t}." for t in ("str", "bytes", "int", "float", "bool", "complex"))
# Methods that change how a class is built or its attributes are read and written.
_HOOKS = frozenset(
    {"__init__", "__new__", "__setattr__", "__delattr__", "__getattr__", "__getattribute__"}
    | {"__post_init__", "model_post_init", "__attrs_post_init__"}
)
_BASE_MODELS = frozenset(("pydantic.BaseModel", "pydantic.main.BaseModel", "pydantic.v1.BaseModel"))
_DATACLASS = frozenset(("dataclasses.dataclass", "pydantic.dataclasses.dataclass"))
_ATTRS = frozenset(
    f"{m}.{d}" for m in ("attr", "attrs") for d in ("s", "attrs", "define", "frozen", "mutable")
)


def _key(node: ast.AST) -> str | None:
    """F in `o.F` or `o["F"]`."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return node.slice.value if isinstance(node.slice.value, str) else None
    return None


def _token_of(call: ast.Call) -> str | None:
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _shadows(node: ast.AST, name: str, fn: ast.AST) -> bool:
    """Whether node is a parameter `name` of a function nested in fn: another variable."""
    return (
        isinstance(node, ast.arg)
        and node.arg == name
        and not any(node is p for p in ast.walk(fn.args))
    )


def _is_arg(call: ast.Call, node: ast.AST) -> bool:
    return any(a is node for a in call.args) or any(
        k.arg and k.value is node for k in call.keywords
    )


def _assigned_to(stmt: ast.AST | None, value: ast.AST) -> str | None:
    """n when stmt is `n = value` (or `n: T = value`)."""
    if isinstance(stmt, ast.Assign) and stmt.value is value and len(stmt.targets) == 1:
        target = stmt.targets[0]
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is value:
        target = stmt.target
    else:
        return None
    return target.id if isinstance(target, ast.Name) else None


def _fixed_default(value: ast.expr | None) -> bool:
    """Whether a field's default is fixed when the class is defined: none, a literal, or
    Field(...) and the like with literals, builtin types and argument-free lambdas of
    literals. Anything else (a factory, a constant read from elsewhere) is not known."""
    fields = ("Field", "field", "ib", "attrib")
    types = ("list", "dict", "set", "tuple", "frozenset", "str", "int", "float", "bool")
    for node in ast.walk(value) if value is not None else ():
        if isinstance(node, ast.Call) and (_dotted(node.func) or [""])[-1] not in fields:
            return False
        if isinstance(node, ast.Lambda) and (node.args.posonlyargs or node.args.args):
            return False
        if isinstance(node, ast.Name) and node.id not in (*fields, *types, "attr", "attrs"):
            return False
    return True


# A method a decorator makes a property, or a name assigned one: what reading it does is
# not known.
_PROPERTY = re.compile(
    rb"@(?:[A-Za-z_][\w.]*\.)?(?:property|cached_property|computed_field|hybrid_property|getter)\b"
    rb"[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)"
    rb"|^[ \t]+(\w+)[ \t]*=[ \t]*(?:[A-Za-z_][\w.]*\.)?(?:property|cached_property)\(",
    re.MULTILINE,
)


def _fixed_type(node: ast.expr) -> bool:
    """Whether an annotation names only types whose values cannot change in place."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):  # a forward reference
            try:
                return _fixed_type(ast.parse(node.value, mode="eval").body)
            except SyntaxError:
                return False
        return node.value is None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _fixed_type(node.left) and _fixed_type(node.right)
    if isinstance(node, ast.Subscript):
        kind = (_dotted(node.value) or [""])[-1]
        items = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
        return kind == "Literal" or (kind in ("Optional", "Union") and all(map(_fixed_type, items)))
    return isinstance(node, ast.Name) and node.id in (
        ("str", "int", "float", "bool", "bytes", "complex", "None")
    )


class _PyTree:
    """One Python file's syntax tree: each node's parent, expressions by byte span (as
    Opengrep reports them), functions and classes by qualname (as _index names them),
    and the dotted name each module-level import binds."""

    def __init__(self, root: Path, rel: str):
        self.rel = rel
        self.module = _module_name(Path(rel))
        self.is_package = Path(rel).name == "__init__.py"
        self.parent: dict[ast.AST, ast.AST] = {}
        self.at: dict[Span, ast.expr] = {}
        self.funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        self.imports: dict[str, str | None] = {}  # None: bound to more than one name
        self.aliases: set[str] = set()  # module-level names assigned a value
        data = opengrep.read_source(root / rel, root)
        self.starts = [0] + [m.end() for m in re.finditer(rb"\r\n|\r|\n", data or b"")]
        tree = None if data is None else opengrep.parse_python(data)
        if tree is None:
            return
        stack: list[tuple[ast.AST, tuple[str, ...]]] = [(tree, ())]
        while stack:  # in source order, so a name defined twice is the later one, as in _index
            node, names = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = ".".join([self.module, *names, node.name]).lstrip(".")
                if isinstance(node, ast.ClassDef):
                    self.classes[q] = node
                else:
                    self.funcs[q] = node
                names = (*names, node.name)
            elif isinstance(node, ast.expr):
                self.at.setdefault(self.span(node), node)
            children = list(ast.iter_child_nodes(node))
            # A keyword argument's value has the call as its parent, as a positional
            # one does.
            up = self.parent[node] if isinstance(node, ast.keyword) else node
            for child in children:
                self.parent[child] = up
            stack.extend((child, names) for child in reversed(children))
        todo = list(tree.body)
        while todo:
            s = todo.pop()
            if isinstance(s, (ast.If, ast.Try)):
                todo += [*s.body, *s.orelse, *getattr(s, "finalbody", [])]
                todo += [x for h in getattr(s, "handlers", []) for x in h.body]
            elif isinstance(s, ast.ImportFrom):
                base = self._from(s)
                for a in s.names:
                    if a.name != "*":
                        self._bind(a.asname or a.name, f"{base}.{a.name}".lstrip("."))
            elif isinstance(s, ast.Import):
                for a in s.names:
                    top = a.name.split(".")[0]
                    self._bind(a.asname or top, a.name if a.asname else top)
            elif isinstance(s, (ast.Assign, ast.AnnAssign)) or type(s).__name__ == "TypeAlias":
                # `type X = ...` (Python 3.12) names X in .name
                targets = s.targets if isinstance(s, ast.Assign) else [getattr(s, "target", None)]
                targets = [x for x in [*targets, getattr(s, "name", None)] if x is not None]
                self.aliases.update(
                    n.id for x in targets for n in ast.walk(x) if isinstance(n, ast.Name)
                )

    def _bind(self, name: str, dotted: str) -> None:
        self.imports[name] = dotted if self.imports.get(name, dotted) == dotted else None

    def _from(self, node: ast.ImportFrom) -> str:
        if not node.level:
            return node.module or ""
        parts = self.module.split(".") if self.module else []
        if not self.is_package:
            parts = parts[:-1]
        parts = parts[: max(0, len(parts) - (node.level - 1))]
        return ".".join([*parts, *([node.module] if node.module else [])])

    def span(self, node: ast.AST) -> Span:
        def off(line: int, col: int) -> int:
            return self.starts[line - 1] + col if 0 < line <= len(self.starts) else -1

        return off(node.lineno, node.col_offset), off(node.end_lineno, node.end_col_offset)

    def inside(self, node: ast.AST, span: Span) -> bool:
        start, end = self.span(node)
        return span[0] <= start and end <= span[1]

    def within(self, node: ast.AST, outer: ast.AST) -> bool:
        while node is not None and node is not outer:
            node = self.parent.get(node)
        return node is outer

    def full(self, dotted: list[str] | None) -> str | None:
        """The dotted name a name written here stands for: through an import, or a
        class of this module."""
        if not dotted:
            return None
        if dotted[0] in self.imports:
            bound = self.imports[dotted[0]]
            return ".".join([bound, *dotted[1:]]) if bound else None
        local = ".".join([self.module, *dotted]).lstrip(".")
        return local if local in self.classes else None


class _PyFields:
    """The field facts of one walk (see Object fields above), each worked out once."""

    def __init__(self, walk: _Walk):
        self.walk = walk
        self.trees: dict[str, _PyTree] = {}
        self.summaries: dict[tuple[str, str, str], _Writes] = {}
        self.busy: set[tuple[str, str, str]] = set()
        self.models: dict[tuple[str, str], dict[str, bool] | None] = {}
        self.fixed: dict[tuple, bool] = {}
        self.properties: set[str] | None = None  # built on first use

    def is_property(self, name: str) -> bool:
        """Whether some repo class has a property of this name."""
        if self.properties is None:
            self.properties = set()
            for rel in opengrep.sources(self.walk.root, {"python"}):
                data = opengrep.read_source(self.walk.root / rel, self.walk.root) or b""
                for m in _PROPERTY.finditer(data):
                    self.properties.add((m.group(1) or m.group(2)).decode())
        return name in self.properties

    def tree(self, rel: str) -> _PyTree:
        if rel not in self.trees:
            self.trees[rel] = _PyTree(self.walk.root, rel)
        return self.trees[rel]

    # -- where the walk asks ---------------------------------------------------

    def param_field(self, path: str, qualname: str, name: str, sink, want: str, allowed) -> str:
        """The field of parameter `name` a hit's sink takes (`want` when the node after
        it asks for one), or "" for the whole value."""
        t = self.tree(path)
        fn = t.funcs.get(qualname)
        return self._field(t, fn, name, None, sink, want, allowed) if fn else ""

    def result_field(self, path: str, span: Span, sink, want: str, allowed) -> str:
        """The same for the result of the call at span, when it is assigned to a name."""
        t = self.tree(path)
        call = t.at.get(span)
        value = call
        stmt = t.parent.get(value)
        if isinstance(stmt, ast.Await):
            value, stmt = stmt, t.parent.get(stmt)
        name = _assigned_to(stmt, value)
        fn = t.parent.get(stmt)
        while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = None if isinstance(fn, (ast.Lambda, ast.ClassDef)) else t.parent.get(fn)
        if not isinstance(call, ast.Call) or name is None or fn is None:
            return ""
        return self._field(t, fn, name, stmt, sink, want, allowed)

    def _field(self, t: _PyTree, fn, name: str, origin, sink, want: str, allowed) -> str:
        s = t.at.get((sink[1], sink[2])) if sink[0] == t.rel else None
        if s is None or not t.within(s, fn) or not self._defs_ok(t, fn, name, origin):
            return ""
        if want:
            if not (isinstance(s, ast.Name) and s.id == name):
                return ""
        else:
            want = self._read(t, fn, name, s, allowed)
        if not want or self.is_property(want):
            return ""
        written = self._writes(t, fn, name, t.span(s))
        return want if written is not None and want not in written else ""

    def elsewhere(self, hit: _Hit, want: str, allowed: set[str]) -> bool:
        """Whether a hit's origin, a parameter or a call result, cannot reach field
        `want` of the name its sink is: every value the name takes is its own
        parameter's, a constant, or a call result Opengrep does not take from the
        call's arguments (`allowed`); the origin is none of those, so it reaches the
        name only written into a field, and nothing writes `want`. Opengrep reports one
        result per sink for all real sources, and one per call name, so dropping a
        source, or a call named as one of the name's own is, could hide another."""
        path, start, end = hit.sink
        t = self.tree(path)
        s = t.at.get((start, end))
        fn = t.parent.get(s)
        while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = t.parent.get(fn)
        if not isinstance(s, ast.Name) or fn is None or hit.origin[0] != path:
            return False
        if self.is_property(want):
            return False
        own = self._own(t, fn, s.id, allowed)
        origin = t.at.get((hit.origin[1], hit.origin[2]))
        if own is None or hit.origin[1] in own:
            return False
        if isinstance(origin, ast.Call) and _token_of(origin) in own.values():
            return False
        written = self._writes(t, fn, s.id, (start, end))
        return written is not None and want not in written

    def _own(self, t: _PyTree, fn, name: str, allowed: set[str]) -> dict[int, str] | None:
        """Where the values of `name` in fn come from (the start of its parameter, and
        of each call assigned to it -> the call's name), when each is one of those or
        a constant. None for a name fn does not bind (a closure's) or binds otherwise."""
        a = fn.args
        out = {t.span(p)[0]: "" for p in (*a.posonlyargs, *a.args, *a.kwonlyargs) if p.arg == name}
        binds = self._bindings(t, fn, name)
        if binds is None or not (out or binds):
            return None
        for stmt, _ in binds:
            if isinstance(stmt, ast.AnnAssign) and stmt.value is None:
                continue
            value = stmt.value if _assigned_to(stmt, getattr(stmt, "value", None)) else None
            if isinstance(value, ast.Await):
                value = value.value
            if isinstance(value, ast.Constant):
                continue
            if not (isinstance(value, ast.Call) and _token_of(value) in allowed):
                return None
            out[t.span(value)[0]] = _token_of(value)
        return out

    def field_value(self, rel: str, qualname: str, span: Span, f: str) -> Span | tuple | None:
        """What the expression at span (an argument, or a return value, in function
        qualname) gives field f, when a constructor there fixes it (model): the span of
        the keyword's value, or () when the field is left out and keeps a default that
        cannot come from the arguments. A name assigned once from such a constructor and
        never written in f counts as the constructor. None otherwise."""
        t = self.tree(rel)
        node = t.at.get(span)
        if isinstance(node, ast.Name):
            fn = t.funcs.get(qualname)
            if fn is None:
                return None
            a = fn.args
            params = (*a.posonlyargs, *a.args, *a.kwonlyargs)
            binds = self._bindings(t, fn, node.id)
            stmt = binds[0][0] if binds and len(binds) == 1 else None
            if any(p.arg == node.id for p in params) or not (
                isinstance(stmt, ast.Assign) and _assigned_to(stmt, stmt.value) == node.id
            ):
                return None
            written = self._writes(t, fn, node.id, span)
            if written is None or f in written:
                return None
            node = stmt.value
        if not isinstance(node, ast.Call) or node.args or any(k.arg is None for k in node.keywords):
            return None
        fields = self.constructed(t, node)
        if fields is None or f not in fields:
            return None
        value = next((k.value for k in node.keywords if k.arg == f), None)
        if value is None:
            return () if fields[f] else None
        return t.span(value)

    # -- which field a value takes -----------------------------------------------

    def _defs_ok(self, t: _PyTree, fn, name: str, origin) -> bool:
        """Whether no assignment of `name` in fn but `origin` uses the name's own value
        (so none can hand the value at origin on, changed), and nothing else binds it."""
        binds = self._bindings(t, fn, name)
        return binds is not None and all(
            stmt is origin
            or not any(isinstance(x, ast.Name) and x.id == name for r in rhs for x in ast.walk(r))
            for stmt, rhs in binds
        )

    @staticmethod
    def _bindings(t: _PyTree, fn, name: str) -> list[tuple[ast.AST, list[ast.expr]]] | None:
        """Each statement in fn that binds `name` (an assignment, a for or with target,
        a walrus) with the expressions its value comes from. None when something else
        binds it too: del, +=, except, import, global, a match pattern, *args, or a
        nested function's parameter (another variable of the same name)."""
        a = fn.args
        if any(p is not None and p.arg == name for p in (a.vararg, a.kwarg)):
            return None
        out = []
        for node in ast.walk(fn):
            if (
                _shadows(node, name, fn)
                or (isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names)
                or (isinstance(node, ast.ExceptHandler) and node.name == name)
                or (
                    isinstance(node, (ast.Import, ast.ImportFrom))
                    and any((x.asname or x.name.split(".")[0]) == name for x in node.names)
                )
            ):
                return None
            if not (isinstance(node, ast.Name) and node.id == name) or isinstance(
                node.ctx, ast.Load
            ):
                continue
            top = node
            while isinstance(t.parent.get(top), (ast.Tuple, ast.List, ast.Starred)):
                top = t.parent[top]
            stmt = t.parent.get(top)
            if isinstance(stmt, ast.Assign) and any(x is top for x in stmt.targets):
                rhs = [stmt.value]
            elif isinstance(stmt, ast.AnnAssign) and stmt.target is top:
                rhs = [stmt.value] if stmt.value else []
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.comprehension)):
                rhs = [stmt.iter]
            elif isinstance(stmt, ast.NamedExpr):
                rhs = [stmt.value]
            elif isinstance(stmt, ast.withitem):
                rhs = [stmt.context_expr]
            else:
                return None
            out.append((stmt, rhs))
        return out

    def _read(self, t: _PyTree, fn, name: str, s: ast.AST, allowed: set[str]) -> str:
        """The one field of `name` the sink expression s can take: s is `name.F` (or
        deeper), or every use of name in fn reads F (or only tests a field), tests the
        name, or hands it to a call in `allowed`, whose result Opengrep does not take
        from its arguments. "" otherwise."""
        node = s
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Constant):
                break
            if isinstance(node.value, ast.Name) and node.value.id == name:
                return _key(node) or ""
            node = node.value
        found = set()
        for occ in self._uses(fn, name):
            up = t.parent.get(occ)
            if isinstance(up, (ast.Attribute, ast.Subscript)) and up.value is occ:
                call = t.parent.get(up)
                if isinstance(call, ast.Call) and call.func is up:
                    if _key(up) not in allowed:
                        return ""
                    continue
                if _key(up) is None:
                    return ""
                if not self._test(t, self._top(t, up)):
                    found.add(_key(up))
            elif isinstance(up, ast.Call) and _is_arg(up, occ) and _token_of(up) in allowed:
                continue
            elif not self._test(t, occ):
                return ""
        return found.pop() if len(found) == 1 else ""

    # -- what a function may write -----------------------------------------------

    def written(self, rel: str, qualname: str, name: str) -> _Writes:
        """The fields function qualname may write on the object its parameter `name`
        is given, or None for any."""
        key = (rel, qualname, name)
        if key not in self.summaries:
            if key in self.busy or len(self.busy) >= _SUMMARY_DEPTH:
                return None  # recursion, or a chain of calls too long to follow
            self.busy.add(key)
            t = self.tree(rel)
            fn = t.funcs.get(qualname)
            got = self._writes(t, fn, name, None) if fn else None
            self.busy.discard(key)
            self.summaries[key] = got
        return self.summaries[key]

    @staticmethod
    def _uses(fn, name: str) -> list[ast.Name]:
        return [
            n
            for n in ast.walk(fn)
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)
        ]

    def _writes(
        self, t: _PyTree, fn, name: str, skip: Span | None, depth: int = 0, raw: bool = False
    ) -> _Writes:
        """The fields the uses of `name` in fn may write, but those inside `skip` (the
        sink: the call the value is followed through). `raw`: the name holds a dict of
        field values, as a pydantic before-validator's argument does."""
        out: set[str] = set()
        for node in ast.walk(fn):
            if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
                return None
            if not (isinstance(node, ast.Name) and node.id == name):
                continue
            if not isinstance(node.ctx, ast.Load):
                if isinstance(t.parent.get(node), ast.AugAssign):
                    return None  # += changes a list or dict in place
                continue  # a new value for the name, not a change to the object
            if skip and (
                t.span(node) == skip
                or (
                    t.inside(node, skip)
                    and not (
                        isinstance(up := t.parent.get(node), ast.Call)
                        and _is_arg(up, node)
                        and t.span(up) != skip
                    )
                )
            ):
                continue
            got = self._use(t, fn, node, skip, depth, raw)
            if got is None:
                return None
            out |= got
        return frozenset(out)

    def _use(self, t: _PyTree, fn, occ: ast.Name, skip, depth: int, raw: bool) -> _Writes:
        up = t.parent.get(occ)
        if isinstance(up, ast.Attribute) and up.value is occ:
            call = t.parent.get(up)
            if isinstance(call, ast.Call) and call.func is up:
                return self._method(t, call, up.attr, raw)
            if raw or up.attr.startswith("__"):
                return None
            return self._path(t, fn, occ.id, up, skip, depth)
        if isinstance(up, ast.Subscript) and up.value is occ:
            return self._path(t, fn, occ.id, up, skip, depth)
        if isinstance(up, ast.Call) and _is_arg(up, occ):
            return self._passed(t, fn, up, occ, skip, depth)
        if raw and isinstance(up, ast.Return):
            return frozenset()  # a validator hands its dict back
        alias = _assigned_to(up, occ)
        if alias is not None and depth < _ALIASES:
            return self._writes(t, fn, alias, skip, depth + 1, raw)
        return frozenset() if self._kept(t, fn, occ, skip, depth) else None

    @staticmethod
    def _top(t: _PyTree, node: ast.AST) -> ast.AST:
        """The outermost of `o.F.G[0]...` above a path node."""
        while (up := t.parent.get(node)) is not None and (
            isinstance(up, (ast.Attribute, ast.Subscript)) and up.value is node
        ):
            node = up
        return node

    def _path(self, t: _PyTree, fn, name: str, head: ast.AST, skip, depth: int) -> _Writes:
        """A use of field F of `name` through `name.F` or `name["F"]` (head), or deeper."""
        key = _key(head)
        one = None if key is None else frozenset((key,))
        top = self._top(t, head)
        if not isinstance(getattr(top, "ctx", None), ast.Load):
            return one  # assigned or deleted
        if key is not None and self._fixed(t, fn, name, key):
            return frozenset()  # read: its value cannot change in place
        call = t.parent.get(top)
        if isinstance(call, ast.Call) and call.func is top:
            # a method of the field's value, which may change it
            return frozenset() if self._immutable(t, call) else one
        return frozenset() if self._kept(t, fn, top, skip, depth) else one

    def _fixed(self, t: _PyTree, fn, name: str, key: str) -> bool:
        """Whether parameter `name` of fn is annotated with a repo class that declares
        field `key` with a type whose values cannot change in place (str, int, None, a
        Literal...), and no method of that name."""
        memo = (t.rel, fn.lineno, fn.col_offset, name, key)
        if memo not in self.fixed:
            a = fn.args
            arg = next((p for p in (*a.posonlyargs, *a.args, *a.kwonlyargs) if p.arg == name), None)
            found = self._annotated(t, arg.annotation) if arg is not None else None
            chain = self._chain(*found, 0) if found else None
            types = [
                s.annotation
                for _, c in (chain[1] if chain else ())
                for s in c.body
                if isinstance(s, ast.AnnAssign)
                and isinstance(s.target, ast.Name)
                and s.target.id == key
            ]
            methods = [
                s
                for _, c in (chain[1] if chain else ())
                for s in c.body
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == key
            ]
            self.fixed[memo] = bool(types) and not methods and _fixed_type(types[0])
        return self.fixed[memo]

    def _annotated(self, t: _PyTree, ann: ast.expr | None):
        """The repo class an annotation names, Optional or not."""
        if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
            try:
                ann = ast.parse(ann.value, mode="eval").body
            except SyntaxError:
                return None
        if isinstance(ann, ast.Subscript) and (_dotted(ann.value) or [""])[-1] == "Optional":
            ann = ann.slice
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            if isinstance(ann.right, ast.Constant) and ann.right.value is None:
                ann = ann.left
        dotted = _dotted(ann) if isinstance(ann, (ast.Name, ast.Attribute)) else None
        return self._class(t, dotted) if dotted else None

    def _kept(self, t: _PyTree, fn, expr: ast.AST, skip, depth: int) -> bool:
        """Whether the value at expr cannot be changed through this use of it."""
        if skip and t.inside(expr, skip):
            return True
        up = t.parent.get(expr)
        if isinstance(up, (ast.BoolOp, ast.Await)) or (
            isinstance(up, ast.IfExp) and up.test is not expr
        ):
            return self._kept(t, fn, up, skip, depth)
        if self._test(t, expr) or isinstance(
            up, (ast.BinOp, ast.UnaryOp, ast.Compare, ast.FormattedValue)
        ):
            return True
        if isinstance(up, ast.Subscript) and up.slice is expr:
            return True
        if isinstance(up, ast.Call) and _is_arg(up, expr):
            return self._passed(t, fn, up, expr, skip, depth) == frozenset()
        alias = _assigned_to(up, expr)
        if alias is not None and depth < _ALIASES:
            return self._writes(t, fn, alias, skip, depth + 1) == frozenset()
        return False

    @staticmethod
    def _test(t: _PyTree, node: ast.AST) -> bool:
        """Whether node's value is only tested: an if, while, assert or conditional
        test, or a comprehension filter, through and/or/not, comparisons and
        isinstance-like checks."""
        while True:
            up = t.parent.get(node)
            check = (
                isinstance(up, ast.Call)
                and isinstance(up.func, ast.Name)
                and up.func.id in ("isinstance", "hasattr", "callable", "len", "bool")
                and _is_arg(up, node)
            )
            if not (
                check
                or isinstance(up, (ast.BoolOp, ast.Compare))
                or (isinstance(up, ast.UnaryOp) and isinstance(up.op, ast.Not))
            ):
                break
            node = up
        if isinstance(up, (ast.If, ast.While, ast.Assert, ast.IfExp)):
            return up.test is node
        return isinstance(up, ast.comprehension) and any(x is node for x in up.ifs)

    def _passed(self, t: _PyTree, fn, call: ast.Call, arg, skip, depth: int) -> _Writes:
        """The fields a call may write on the value of its argument arg."""
        name = _token_of(call)
        f = call.func
        if (isinstance(f, ast.Name) and name in ("setattr", "delattr", "getattr")) or (
            isinstance(f, ast.Attribute)
            and name in ("__setattr__", "__delattr__")
            and isinstance(f.value, ast.Name)
            and f.value.id == "object"
        ):
            if not call.args or call.args[0] is not arg:
                return None  # stored in another object
            key = call.args[1] if len(call.args) > 1 else None
            key = key.value if isinstance(key, ast.Constant) else None
            if name == "getattr" and self._kept(t, fn, call, skip, depth):
                return frozenset()
            if not isinstance(key, str) or key.startswith("__"):
                return None  # any field, or all of them through __dict__
            return frozenset((key,))
        edges = self.walk.edges_at(t.rel, t.span(call))
        if isinstance(f, ast.Name) and name in _PURE and not any(e.callee_file for e in edges):
            return frozenset()
        span = t.span(arg)
        return self._targets(
            t,
            call,
            edges,
            lambda g, c: [p for p in g.positional + g.kwonly if span in _binds(g, c, p)],
        )

    def _method(self, t: _PyTree, call: ast.Call, attr: str, raw: bool) -> _Writes:
        """The fields `o.attr(...)` may write on o."""
        if raw:
            if attr in _DICT_READS:
                return frozenset()
            key = call.args[0] if call.args else None
            if attr in ("setdefault", "pop") and isinstance(key, ast.Constant):
                return frozenset((key.value,)) if isinstance(key.value, str) else None
            return None
        if self._immutable(t, call):
            return frozenset()
        edges = self.walk.edges_at(t.rel, t.span(call))
        if (
            edges
            and attr in _MODEL_READS
            and all(
                e.how == "type-resolved"
                and not e.callee_file
                and (e.callee or "").startswith("pydantic.")
                for e in edges
            )
        ):
            return frozenset()
        return self._targets(t, call, edges, lambda g, _: [] if g.static else g.positional[:1])

    def _immutable(self, t: _PyTree, call: ast.Call) -> bool:
        """Whether the call is type-resolved to a method of a value that cannot change."""
        edges = self.walk.edges_at(t.rel, t.span(call))
        return bool(edges) and all(
            e.how == "type-resolved"
            and not e.callee_file
            and (e.callee or "").startswith(_IMMUTABLE)
            for e in edges
        )

    def _targets(self, t: _PyTree, call: ast.Call, edges: list[CallEdge], bind) -> _Writes:
        """The union of written() over the parameters bind(target, call) names in each
        target of the call: any field when a target is not repo code or not known."""
        if not edges or any(
            e.how == "unresolved" or not e.callee_file or not e.callee_line for e in edges
        ):
            return None
        if (
            len({e.callee for e in edges if e.how in ("name-match", "override", "dispatch")})
            > MAX_WRITE_TARGETS
        ):
            return None
        c = self.walk.file(t.rel).calls.get(t.span(call))
        if c is None or c.star:
            return None
        out: set[str] = set()
        for e in edges:
            g = self.walk.file(e.callee_file).by_line.get(e.callee_line)
            node = self.tree(e.callee_file).funcs.get(g.qualname) if g else None
            if node is None:
                return None  # a class without __init__ keeps the value as a field
            names = bind(g, c)
            if not names and (node.args.vararg or node.args.kwarg):
                return None
            for p in names:
                got = self.written(e.callee_file, g.qualname, p)
                if got is None:
                    return None
                out |= got
        return frozenset(out)

    # -- constructors ------------------------------------------------------------

    def constructed(self, t: _PyTree, call: ast.Call) -> dict[str, bool] | None:
        """model() of the one repo class a call is type-resolved to construct."""
        edges = self.walk.edges_at(t.rel, t.span(call))
        if not edges or len({(e.callee_file, e.callee) for e in edges}) != 1:
            return None
        e = edges[0]
        if e.how != "type-resolved" or not e.callee_file or not e.callee:
            return None
        g = self.walk.file(e.callee_file).by_line.get(e.callee_line)
        if g is not None and g.name != "__init__":
            return None
        return self.model(e.callee_file, g.qualname.rpartition(".")[0] if g else e.callee)

    def model(self, rel: str, qual: str) -> dict[str, bool] | None:
        """For a class whose constructor's keywords are its fields, each field a keyword
        sets as given -> whether its default, when left out, cannot come from the other
        arguments. None for any other class."""
        key = (rel, qual)
        if key not in self.models:
            self.models[key] = None  # a class among its own bases
            t = self.tree(rel)
            cls = t.classes.get(qual)
            self.models[key] = self._model(t, cls) if cls else None
        return self.models[key]

    def _model(self, t: _PyTree, cls: ast.ClassDef) -> dict[str, bool] | None:
        got = self._chain(t, cls, 0)
        if got is None or len(got[0]) > 1:
            return None
        kinds, chain = got
        if not kinds:
            return self._plain(cls) if len(chain) == 1 else None
        fields: dict[str, bool] = {}
        written: set[str] = set()
        names: set[str] = set()  # methods, properties and class attributes
        for tc, c in chain:
            for s in c.body:
                for node in ast.walk(s):
                    if isinstance(node, ast.keyword) and node.arg and "alias" in node.arg:
                        return None
                    if isinstance(node, ast.Constant) and node.value == "alias":
                        return None  # pydantic v1's Config.fields
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                        if "alias" in node.id:
                            return None  # an alias generator in a Config class
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if s.name in _HOOKS:
                        return None
                    names.add(s.name)
                    w = self._validator(tc, s)
                    if w is None:
                        return None
                    written |= w
                elif isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
                    if "ClassVar" in ast.unparse(s.annotation):
                        names.add(s.target.id)
                    elif self._validated(tc, s.annotation):
                        written.add(s.target.id)
                    elif "attrs" in kinds and s.target.id.startswith("_"):
                        return None  # attrs names its keyword without the underscore
                    else:
                        fields.setdefault(s.target.id, _fixed_default(s.value))
                elif isinstance(s, ast.Assign):
                    names.update(
                        n.id for x in s.targets for n in ast.walk(x) if isinstance(n, ast.Name)
                    )
                elif isinstance(s, ast.ClassDef):
                    names.add(s.name)
        return {f: fixed for f, fixed in fields.items() if f not in names | written}

    def _chain(self, t: _PyTree, cls: ast.ClassDef, depth: int):
        """(how the class is built: "pydantic", "dataclass", "attrs" or none for a plain
        class, the class and its repo base classes), or None for a base or decorator
        that is not known."""
        if depth > 8 or any(k.arg == "metaclass" for k in cls.keywords):
            return None
        kinds: set[str] = set()
        chain = [(t, cls)]
        for d in cls.decorator_list:
            name = t.full(_dotted(d.func if isinstance(d, ast.Call) else d))
            if name in _DATACLASS:
                kinds.add("dataclass")
            elif name in _ATTRS:
                kinds.add("attrs")
            else:
                return None
        for base in cls.bases:
            dotted = _dotted(_unsubscript(base))
            if dotted == ["object"]:
                continue
            if t.full(dotted) in _BASE_MODELS:
                kinds.add("pydantic")
                continue
            found = self._class(t, dotted)
            got = self._chain(*found, depth + 1) if found else None
            if got is None:
                return None
            kinds |= got[0]
            chain += got[1]
        return kinds, chain

    def _class(self, t: _PyTree, dotted: list[str] | None):
        """The repo class a base class name stands for: (its file's tree, the class)."""
        name = t.full(dotted)
        for _ in range(5):  # through re-exports
            module, _, short = (name or "").rpartition(".")
            tree = self._module(module)
            if tree is None:
                return None
            if name in tree.classes:
                return tree, tree.classes[name]
            name = tree.imports.get(short)
        return None

    def _module(self, module: str) -> _PyTree | None:
        stem = module.replace(".", "/")
        for rel in (f"{stem}.py", f"{stem}/__init__.py"):
            if module and (self.walk.root / rel).is_file():
                return self.tree(rel)
        return None

    def _validated(self, t: _PyTree, ann: ast.expr) -> bool:
        """Whether a field's annotation may carry validators, which may compute the field
        from others: Annotated metadata, any call, or a type alias of the repo."""
        todo = [ann]
        while todo:
            node = todo.pop()
            if isinstance(node, ast.Subscript) and (_dotted(node.value) or [""])[-1] == "Literal":
                continue  # its strings are values, not names
            todo.extend(ast.iter_child_nodes(node))
            if isinstance(node, ast.Call) or (
                isinstance(node, ast.Name) and node.id == "Annotated"
            ):
                return True
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                try:  # a forward reference
                    todo.append(ast.parse(node.value, mode="eval").body)
                except SyntaxError:
                    return True
            dotted = _dotted(node) if isinstance(node, (ast.Name, ast.Attribute)) else None
            if dotted and len(dotted) == 1 and dotted[0] in t.aliases:
                return True
            module, _, short = ((t.full(dotted) if dotted else None) or "").rpartition(".")
            tree = self._module(module) if module else None
            if tree is not None and short in tree.aliases:
                return True
        return False

    def _validator(self, t: _PyTree, fn) -> _Writes:
        """The fields a pydantic validator may set: a field validator's own fields, and
        a before-validator's writes to the dict of values it is given. Nothing for
        another method; None for any other kind of validator."""
        out: set[str] = set()
        for d in fn.decorator_list:
            call = d if isinstance(d, ast.Call) else None
            kind = (_dotted(call.func if call else d) or [""])[-1]
            if kind in ("field_validator", "validator"):
                keys = [a.value for a in call.args if isinstance(a, ast.Constant)] if call else []
                if not call or len(keys) != len(call.args) or "*" in keys:
                    return None
                out.update(k for k in keys if isinstance(k, str))
            elif kind in ("model_validator", "root_validator"):
                mode = next(
                    (k.value for k in (call.keywords if call else []) if k.arg == "mode"), None
                )
                if kind == "model_validator" and not (
                    isinstance(mode, ast.Constant) and mode.value == "before"
                ):
                    return None
                params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
                got = self._writes(t, fn, params[1], None, raw=True) if len(params) > 1 else None
                returns = [r.value for r in ast.walk(fn) if isinstance(r, ast.Return)]
                if got is None or not all(
                    isinstance(r, ast.Name) and r.id == params[1] for r in returns
                ):
                    return None  # a dict built anew may set any field
                out |= got
        return frozenset(out)

    @staticmethod
    def _plain(cls: ast.ClassDef) -> dict[str, bool] | None:
        """A class with no base whose own __init__ only does self.x = x."""
        methods = {
            s.name: s for s in cls.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        init = methods.get("__init__")
        if init is None or (set(methods) & _HOOKS) - {"__init__"} or init.decorator_list:
            return None
        a = init.args
        params = [p.arg for p in [*a.posonlyargs, *a.args, *a.kwonlyargs]]
        if a.vararg or a.kwarg or not params:
            return None
        body = init.body
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
            body = body[1:]  # the docstring
        fields = {}
        for s in body:
            target = s.targets[0] if isinstance(s, ast.Assign) and len(s.targets) == 1 else None
            if not (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id == params[0]
                and isinstance(s.value, ast.Name)
                and s.value.id == target.attr
                and target.attr in params[1:]
            ):
                return None
            fields[target.attr] = True  # a parameter's default is fixed when def runs
        names = set(methods) | {
            n.id
            for s in cls.body
            if isinstance(s, ast.Assign)
            for x in s.targets
            for n in ast.walk(x)
            if isinstance(n, ast.Name)
        }
        return {f: True for f in fields if f not in names}


_TS_IDENT = re.compile(rb"[A-Za-z_$][A-Za-z0-9_$]*")
_TS_NOISE = re.compile(rb"//[^\n]*|/\*[\s\S]*?\*/")
_TS_UNMUTATED_DEPTH = 8


def _ts_blank(m: re.Match[bytes]) -> bytes:
    return b" " * (m.end() - m.start())


class _TsFields:
    """Object-literal field sensitivity for TypeScript and JavaScript, backed by the
    `objects` and `fn_fields` tables from rowan2.ts/extract.js."""

    def __init__(self, walk: _Walk):
        self.walk = walk
        self._indexed: dict[str, tuple[dict, dict, dict, dict]] = {}
        self._sources: dict[str, bytes] = {}
        self._unmutated: dict[tuple[str, str, str], bool] = {}

    def _file(self, rel: str):
        if rel not in self._indexed:
            data = self.walk.tables.get(rel) or {}
            objects: dict[Span, dict[str, Span]] = {}
            for s, e, entries in data.get("objects", ()):
                objects[(s, e)] = {k: (vs, ve) for k, vs, ve in entries}
            single_objs: dict[Span, Span] = {}
            params: dict[tuple[str, str], tuple] = {}
            call_results: dict[Span, tuple] = {}
            for qualname, srows, prows, rrows in data.get("fn_fields", ()):
                for us, ue, os_, oe in srows:
                    single_objs[(us, ue)] = (os_, oe)
                for pname, mutated, passed_to, path2_clean, prop_sinks, var_fields in prows:
                    params[(qualname, pname)] = (
                        mutated,
                        tuple(tuple(c) for c in passed_to),
                        path2_clean,
                        tuple((ps, pe, k) for ps, pe, k in prop_sinks),
                        {v: tuple(fs) for v, fs in var_fields},
                    )
                for cs, ce, local_name, prop_sinks, var_fields in rrows:
                    call_results[(cs, ce)] = (
                        local_name,
                        tuple((ps, pe, k) for ps, pe, k in prop_sinks),
                        {v: tuple(fs) for v, fs in var_fields},
                    )
            self._indexed[rel] = (objects, single_objs, params, call_results)
        return self._indexed[rel]

    def _source(self, rel: str) -> bytes:
        if rel not in self._sources:
            self._sources[rel] = opengrep.read_source(self.walk.root / rel, self.walk.root) or b""
        return self._sources[rel]

    def _sink_fields(
        self,
        rel: str,
        sink: tuple[str, int, int],
        tracked_name: str,
        prop_sinks: tuple[tuple[int, int, str], ...],
        var_fields: dict[str, tuple[str, ...]],
    ) -> tuple[str, ...]:
        _, start, end = sink
        if tracked_name and not tracked_name.isascii():
            return ()
        raw = self._source(rel)
        if not (0 <= start <= end <= len(raw)):
            return ()
        fields: set[str] = set()
        skip: list[tuple[int, int]] = []
        for ps, pe, fname in prop_sinks:
            if start <= ps and pe <= end:
                fields.add(fname)
                skip.append((ps - start, pe - start))
        cleaned = _TS_NOISE.sub(_ts_blank, raw[start:end])
        for m in _TS_IDENT.finditer(cleaned):
            ms, me = m.start(), m.end()
            if any(ss <= ms and me <= se for ss, se in skip):
                continue
            if ms > 0 and cleaned[ms - 1 : ms] == b"." and cleaned[max(0, ms - 3) : ms] != b"...":
                continue
            ident = m.group().decode("utf-8", errors="ignore")
            if tracked_name and ident == tracked_name:
                return ()
            fields.update(var_fields.get(ident, ()))
        return tuple(sorted(fields)) if fields else ()

    def param_unmutated(
        self, rel: str, qualname: str, name: str, busy: frozenset = frozenset()
    ) -> bool:
        key = (rel, qualname, name)
        if key in self._unmutated:
            return self._unmutated[key]
        if key in busy or len(busy) >= _TS_UNMUTATED_DEPTH:
            return False
        _, _, params, _ = self._file(rel)
        info = params.get((qualname, name))
        if info is None or info[0]:
            self._unmutated[key] = False
            return False
        next_busy = busy | {key}
        for line, col, arg_idx in info[1]:
            edges = self.walk.by_site.get((rel, line, col), [])
            if not edges:
                self._unmutated[key] = False
                return False
            for e in edges:
                if e.how != "type-resolved" or not e.callee_file or not e.callee_line:
                    self._unmutated[key] = False
                    return False
                fn = self.walk.file(e.callee_file).by_line.get(e.callee_line)
                if fn is None or arg_idx >= len(fn.positional):
                    self._unmutated[key] = False
                    return False
                if fn.variadic and arg_idx >= len(fn.positional) - 1:
                    self._unmutated[key] = False
                    return False
                if not self.param_unmutated(
                    e.callee_file, fn.qualname, fn.positional[arg_idx], next_busy
                ):
                    self._unmutated[key] = False
                    return False
        self._unmutated[key] = True
        return True

    def param_fields(
        self, path: str, qualname: str, name: str, sink: tuple[str, int, int]
    ) -> tuple[str, ...]:
        if sink[0] != path:
            return ()
        _, _, params, _ = self._file(path)
        info = params.get((qualname, name))
        if info is None:
            return ()
        _, _, path2_clean, prop_sinks, var_fields = info
        for ps, pe, fname in prop_sinks:
            if (sink[1], sink[2]) == (ps, pe):
                return (fname,) if self.param_unmutated(path, qualname, name) else ()
        if not path2_clean:
            return ()
        return self._sink_fields(path, sink, name, prop_sinks, var_fields)

    def result_fields(
        self, path: str, call_span: Span, sink: tuple[str, int, int]
    ) -> tuple[str, ...]:
        if sink[0] != path:
            return ()
        _, _, _, call_results = self._file(path)
        info = call_results.get(call_span)
        if info is None:
            return ()
        local_name, prop_sinks, var_fields = info
        for ps, pe, fname in prop_sinks:
            if (sink[1], sink[2]) == (ps, pe):
                return (fname,)
        return self._sink_fields(path, sink, local_name, prop_sinks, var_fields)

    def field_values(
        self, rel: str, span: Span, fields: tuple[str, ...]
    ) -> list[tuple[str, Span]] | None:
        objects, single_objs, _, _ = self._file(rel)
        props = objects.get(span)
        if props is None and span in single_objs:
            props = objects.get(single_objs[span])
        if props is None:
            return None
        return [(f, props[f]) for f in fields if f in props]


# ---------------------------------------------------------------------------
# The backward walk
# ---------------------------------------------------------------------------

# Graph nodes, all starting with the class id:
#   (cls, "param", file, qualname, name, ctx, f)  a parameter that leads to a sink: only
#                                              its field f when f is not ""
#   (cls, "arg", file, start, end, ctx, f)     an argument that leads to a sink: only its
#                                              field f when f is not "" (Python)
#   (cls, "field", file, start, end, ctx, f)   the value a struct literal gives the field
#                                              f an argument's parameter leads on (Go)
#   (cls, "result", file, start, end, ctx, i, f)  a call whose result leads to a sink: its
#                                              result at position i (Go), -1 for all; only
#                                              its field f when f is not "" (Python)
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
        opaque_by_lang: dict[str, set[str]] | None = None,
    ):
        self.root, self.ruleset, self.opaque, self.timeout = root, ruleset, opaque, timeout
        self.language = language
        self.syntax = _SYNTAX["java"] if language == "jvm" else _SYNTAX[language]
        self.tables = tables or {}
        self.opaque_by_lang = opaque_by_lang or {}
        if classes is None:
            if language == "jvm":
                classes = [c for c in ruleset.classes if c.language in _JVM_LANGUAGES]
            else:
                classes = [c for c in ruleset.classes if c.language == language]
        self.classes = {c.id: c for c in classes}
        self.binary = opengrep.require_opengrep()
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
        self.extra_call_names: set[str] = set()
        self.files: dict[str, _File] = {}
        self.words: dict[str, set[str]] = {}  # by file, built on first use
        self.arg_calls: dict[str, set[str]] = {}  # by file, built on first use
        self.guard_repo = Repo(root)  # parsed files for the guard check
        self.guard_foreign = (
            _Foreign(root, [], edges) if self.language in ("typescript", "jvm") else None
        )
        self.go_fields: dict[str, resolve_go.Fields] = {}  # by file, built on first use
        self.py_fields = _PyFields(self)
        self.ts_fields = _TsFields(self)
        self.out: dict[tuple, dict[tuple, tuple]] = {}  # origin -> target -> (steps, edge)
        self.seen: set[tuple] = set()
        self.asked: set[tuple] = set()  # questions Opengrep has answered
        self.answers: dict[tuple, list[_Hit]] = {}  # (cls, file, start, end) of a sink -> hits
        self.next: set[tuple] = set()
        self.sources: set[tuple] = set()
        self.unresolved: set[tuple] = set()
        self.bounded: set[tuple] = set()
        self._source_func_kinds: dict[tuple[str, str], set[SourceKind]] | None = None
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
        rowan2.resolve_py or rowan2.resolve_ts) or a dispatch-table edge
        (how="dispatch") is left out: those paths are tried on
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
                if origin not in direct and (
                    edge is None or edge.how not in ("override", "dispatch")
                ):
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

    def origin(self, hit: _Hit, ctx: tuple, want: str = "") -> tuple | None:
        """The graph node a hit starts from, or None when it is not a node. `want`: the
        field of the hit's sink the node after it leads on (Python)."""
        path, start, end = hit.origin
        paired = self.kinds.get(hit.origin, set()) & set(self.classes[hit.cls].source_kinds)
        if paired:
            return (hit.cls, "source", path, start, end, min(paired).value)
        if (
            self.language == "python"
            and want
            and self.py_fields.elsewhere(hit, want, self.allowed(hit.sink))
        ):
            return None  # it reaches other fields only
        f = self.file(path)
        if start in f.params:
            qualname, name = f.params[start]
            defs = [fn for fn in f.by_line.values() if fn.qualname == qualname]
            if self.language in ("typescript", "javascript"):
                field_name = self.ts_fields.param_fields(path, qualname, name, hit.sink)
            elif self.language != "python":
                field_name = self.read_field(path, qualname, name, hit.sink)
            elif not defs or not (ctx or any(self.callers.get((path, fn.line)) for fn in defs)):
                field_name = ""  # the walk goes no further, so the field is not needed
            else:
                allowed = self.allowed(hit.sink)
                field_name = self.py_fields.param_field(
                    path, qualname, name, hit.sink, want, allowed
                )
            return (hit.cls, "param", path, qualname, name, ctx, field_name)
        if (start, end) in f.assigned:
            (start, end), i = f.assigned[(start, end)]
            return (hit.cls, "result", path, start, end, ctx, i, "")
        # A multi-value call reaches a sink only through the names its results are
        # assigned to, each a source of its own, so the call itself is not one.
        if (start, end) in f.calls and (start, end) not in f.multi:
            if self.language in ("typescript", "javascript"):
                field_name = self.ts_fields.result_fields(path, (start, end), hit.sink)
            elif self.language == "python":
                allowed = self.allowed(hit.sink)
                field_name = self.py_fields.result_field(
                    path, (start, end), hit.sink, want, allowed
                )
            else:
                field_name = ""
            return (hit.cls, "result", path, start, end, ctx, -1, field_name)
        return None

    def allowed(self, sink: tuple[str, int, int]) -> set[str]:
        """The repo calls whose results Opengrep took as clean in the question a hit
        answers: the opaque calls but the one the question is about, if any."""
        owner = self.file(sink[0]).owners.get((sink[1], sink[2]))
        return self.opaque - {owner.token} if owner else self.opaque

    def edges_at(self, rel: str, span: Span) -> list[CallEdge]:
        """The edges of the call at span in rel."""
        call = self.file(rel).calls.get(span)
        return self.by_site.get((rel, *call.key), []) if call else []

    def arrive(self, node: tuple) -> None:
        """Handle a node just linked into the graph."""
        if node[1] == "source":
            self.sources.add(node)
        elif node[1] == "result":
            self.reach(node)
        elif node[1] == "param" and node not in self.seen:
            self.seen.add(node)
            cls, _, path, qualname, name, ctx, field_name = node
            defs = [fn for fn in self.file(path).by_line.values() if fn.qualname == qualname]
            for fn in defs:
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
                        for arg in self.bound(cls, e, span, ctx[:-1], field_name):
                            self.link(arg, node, (), e)
                            self.reach(arg)

    def bound(self, cls: str, e: CallEdge, span: Span, ctx: tuple, field_name):
        """The nodes for the argument at span when it binds a parameter that leads to a
        sink through field_name only ("" or () for all of it): the argument, the values
        a constructor (Python), struct literal (Go) or object literal (TS/JS) gives
        those fields there, or [] when the field keeps a default or zero there."""
        if not field_name:
            return [(cls, "arg", e.file, *span, ctx, "")]
        if self.language in ("typescript", "javascript"):
            values = self.ts_fields.field_values(e.file, span, field_name)
            if values is None:
                return [(cls, "arg", e.file, *span, ctx, "")]
            return [(cls, "field", e.file, *vspan, ctx, fname) for fname, vspan in values]
        if self.language == "python":
            value = self.py_fields.field_value(e.file, e.caller, span, field_name)
        else:
            value = self.field_value(e, span, field_name)
        if value == ():
            return []
        if value is None:
            # Python asks what reaches the field of the argument; Go, the argument
            return [
                (cls, "arg", e.file, *span, ctx, field_name if self.language == "python" else "")
            ]
        if self.language == "python":
            return [(cls, "arg", e.file, *value, ctx, "")]
        return [(cls, "field", e.file, *value, ctx, field_name)]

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
                syntax = _SYNTAX[_file_lang(rel, self.language)]
                found = (w.decode() for p in syntax.words for w in p.findall(data))
                self.words[rel] = set(found)
            out |= self.words[rel]
        return out

    def called_in_args(self, files: list[str]) -> set[str]:
        """The names called as the start of an argument in these files, as `build` in
        `create(url, build(x))`: the calls _opaque_arg_sanitizers may clear."""
        out = set()
        for rel in files:
            if rel not in self.arg_calls:
                data = opengrep.read_source(self.root / rel, self.root) or b""
                self.arg_calls[rel] = {m.decode() for m in _ARG_CALL.findall(data)}
            out |= self.arg_calls[rel]
        return out

    def opaque_for(self, lang: str) -> set[str]:
        return self.opaque_by_lang.get(lang, self.opaque)

    def rules(
        self,
        prefix: str,
        cls: BugClass,
        sinks: list,
        files: list[str],
        real: bool,
        asked: set[str] = frozenset(),
        extra: tuple[dict, ...] = (),
        lang: str | None = None,
    ) -> list[dict]:
        """Rules for one class: parameters, call results, and (when asked) real sources
        each in a rule of their own. In one rule, a source that is the whole sink
        expression (`run_it(foo(x))`) hides the other sources inside it."""
        rule_lang = lang or cls.language
        syntax = _SYNTAX[rule_lang]
        present = self.present(files)
        call_names = self.call_names & present
        calls = _calls(call_names, syntax) + _assigned(call_names, syntax)
        groups = {"params": [syntax.params], "calls": calls}
        if real:
            src_patterns = self.src_for(cls, files, rule_lang)
            if src_patterns:
                groups["src"] = src_patterns
        # Repo calls do not pass taint through on their own: the walk follows the
        # callee instead. Except calls asked about (Opengrep checks no sink that is a
        # direct argument of a sanitized call, exact or not; `exact` only keeps sinks
        # nested deeper). In the calls rule the source calls clear their arguments
        # instead of their result, which is a source there (_opaque_arg_sanitizers).
        opaque = (self.opaque_for(rule_lang) & present) - asked
        return [
            _rule(
                f"{prefix}-{name}.{cls.id}",
                cls,
                sources,
                sinks,
                self.ruleset,
                opaque - call_names if name == "calls" else opaque,
                self.extra_sources(name, extra),
                opaque & call_names if name == "calls" else set(),
                asked,
                opaque & call_names & self.called_in_args(files),
                language=rule_lang,
            )
            for name, sources in groups.items()
            if sources
        ]

    def ask(self, files: list[str], rules: list[dict], *, jobs: int = 1) -> list[_Hit] | None:
        got = self.ask_one(files, rules, jobs=jobs)
        if got is None:
            return None
        hits, kinds = got
        for at, k in kinds.items():
            self.kinds.setdefault(at, set()).update(k)
        return hits

    def ask_one(self, files: list[str], rules: list[dict], *, jobs: int = 1):
        """_run, once a slot is free. A run that times out or fails is counted
        (counting_timeouts)."""
        with _SLOTS:
            got = _run(self.binary, self.root, files, rules, self.timeout, jobs=jobs)
        if got is None:
            with _TIMED_OUT_LOCK:
                counts = _TIMED_OUT.get(Path(self.root).resolve())
                if counts is not None:
                    counts[self.language] = counts.get(self.language, 0) + 1
        return got

    def ask_all(self, groups: list[tuple[list[str], list[dict]]]) -> list[_Hit] | None:
        """ask() for each (files, rules) group, as Opengrep runs side by side. One run
        applies a file's rules one after another, so a large file asked many questions
        held up a whole round; separate runs spread those rules over the cores."""
        if not groups:
            return []
        if len(groups) == 1:
            got = [self.ask_one(*groups[0], jobs=PARALLEL_RUNS)]
        else:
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

    def src_for(self, cls: BugClass, files: list[str], lang: str | None = None) -> list[dict]:
        """The source patterns for only the SourceKinds present in `files`."""
        file_set = set(files)
        present_kinds: set[SourceKind] = set()
        for (path, _, _), ks in self.kinds.items():
            if path in file_set:
                present_kinds |= ks
        needed = present_kinds & set(cls.source_kinds)
        if not needed:
            return []
        target_lang = lang or cls.language
        return [
            s.opengrep
            for s in sorted(self.ruleset.sources, key=lambda s: s.id)
            if s.language == target_lang and s.kind in needed
        ]

    def extra_sources(self, group: str, extra: tuple[dict, ...]) -> tuple[dict, ...]:
        """The extra sources (DB reads and the like) the rule of one group gets."""
        return extra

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
        kinds = {k for cls in self.classes.values() for k in cls.source_kinds}
        if self.language == "jvm":
            groups = []
            files: list[str] = []
            for lang in _JVM_LANGUAGES:
                lfiles = opengrep.sources(self.root, {lang})
                if not lfiles:
                    continue
                files.extend(lfiles)
                krules = _kind_rules(self.ruleset, kinds, lang)
                if krules:
                    groups.append((lfiles, krules))
            if not files:
                return []
            if groups and self.ask_all(groups) is None:
                self.bounded.add(("source search",))
                return []
            return files if self.kinds else []
        files = opengrep.sources(self.root, set(self.syntax.languages))
        if not files:
            return []
        if self.language == "python" and len(files) > 10:
            all_hints = opengrep.python_source_hints(self.ruleset)
            active_hints = {k: all_hints[k] for k in kinds if k in all_hints}
            cands_by_kind: dict[SourceKind, list[str]] = {k: [] for k in kinds}
            for rel in files:
                data = opengrep.read_source(self.root / rel, self.root) if active_hints else None
                for kind in kinds:
                    hint_re = active_hints.get(kind)
                    if hint_re is None or (data is not None and hint_re.search(data)):
                        cands_by_kind[kind].append(rel)
            groups = []
            for kind in sorted(kinds, key=lambda k: k.value):
                cands = cands_by_kind[kind]
                krules = _kind_rules(self.ruleset, {kind}, "python") if cands else []
                if krules:
                    groups.append((cands, krules))
            if groups and self.ask_all(groups) is None:
                self.bounded.add(("source search",))
                return []
        elif (
            self.ask(
                files,
                _kind_rules(self.ruleset, kinds, self.language),
                jobs=PARALLEL_RUNS,
            )
            is None
        ):
            self.bounded.add(("source search",))
            return []
        if self.language == "python":
            extra_kinds, extra_calls = _cross_module_sources(self.root, files, self.ruleset)
            for at, ks in extra_kinds.items():
                matched = ks & kinds
                if matched:
                    self.kinds.setdefault(at, set()).update(matched)
            self.extra_call_names |= extra_calls
        if self.language in ("typescript", "javascript") and SourceKind.tool_param in kinds:
            for rel, table in self.tables.items():
                for start, end in table.get("mcp_sources", ()):
                    self.kinds.setdefault((rel, start, end), set()).add(SourceKind.tool_param)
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
        if self.kinds:
            found_kinds = set().union(*self.kinds.values())
            active_classes = [
                cls
                for cls in self.classes.values()
                if (set(cls.source_kinds) & found_kinds) and self.sinks(cls)
            ]
        else:
            active_classes = [cls for cls in self.classes.values() if self.sinks(cls)]
        if not active_classes:
            return
        # Stage 1: discover which (class, file) pairs actually contain a sink.
        if self.language == "jvm":
            sink_groups = []
            for lang in _JVM_LANGUAGES:
                lfiles = [f for f in files if _file_lang(f, "jvm") == lang]
                lrules = [
                    {
                        "id": f"xf-has-sink.{cls.id}",
                        "languages": list(_SYNTAX[lang].languages),
                        "severity": "INFO",
                        "message": cls.id,
                        "metadata": {"rowan_sink_cls": cls.id},
                        "pattern-either": [
                            {k: v for k, v in s.items() if k not in ("by-side-effect", "exact")}
                            for s in self.sinks(cls)
                        ],
                    }
                    for cls in active_classes
                    if cls.language == lang
                ]
                if lfiles and lrules:
                    sink_groups.append((lfiles, lrules))
            sink_hits = self.ask_all(sink_groups) if sink_groups else []
        else:
            sink_rules = [
                {
                    "id": f"xf-has-sink.{cls.id}",
                    "languages": list(self.syntax.languages),
                    "severity": "INFO",
                    "message": cls.id,
                    "metadata": {"rowan_sink_cls": cls.id},
                    "pattern-either": [
                        {k: v for k, v in s.items() if k not in ("by-side-effect", "exact")}
                        for s in self.sinks(cls)
                    ],
                }
                for cls in active_classes
            ]
            sink_hits = self.ask(files, sink_rules, jobs=PARALLEL_RUNS)
        if sink_hits is None:
            self.bounded.add(("round 0",))
            return
        sink_files: dict[str, set[str]] = {}
        for h in sink_hits:
            sink_files.setdefault(h.cls, set()).add(h.sink[0])
        # Stage 2: run taint Round 0 only on matched (class, file) pairs in parallel.
        groups = []
        for cls in active_classes:
            cls_files = sorted(sink_files.get(cls.id, ()))
            if not cls_files:
                continue
            # A cache entry read by a parameter and handed to a sink in the same
            # function is the cache's, as when it is returned (_CACHE_GET). Not the
            # database reads: here they lose the key passed on beside a row
            # (announce_by_id in the db_lookup fixture), cause not yet known.
            cls_rules = self.rules(
                "xf-sink",
                cls,
                self.sinks(cls),
                cls_files,
                real=real,
                extra=(_CACHE_GET,),
                lang=cls.language,
            )
            if cls_rules:
                groups.append((cls_files, cls_rules))
        if groups:
            hits = self.ask_all(groups)
            if hits is None:
                self.bounded.add(("round 0",))
                hits = []
        else:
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

    def down_closure(self, start: set[tuple[str, str]]) -> set[tuple[str, str]]:
        """Downward closure over both call edges and lexically nested functions, so
        callbacks passed to unresolved wrappers (e.g. tryCatch(async () => ...))
        stay reachable from their enclosing function."""
        out, todo = set(start), sorted(start)
        while todo:
            cur = todo.pop()
            nexts = set(self.down.get(cur, ()))
            path, q = cur
            nexts.update((path, child) for child in self.file(path).nested(q))
            for nxt in sorted(nexts - out):
                out.add(nxt)
                todo.append(nxt)
        return out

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
        self.near = self.down_closure(_closure(start, self.up))
        # Results of repo calls are sources (the callee may return a source or pass
        # an argument through), and so are unresolved calls, to be counted when reached.
        near = [e for e in self.edges if (e.file, e.caller) in self.near]
        repo = [e for e in near if e.callee_file]
        unresolved = [e for e in near if e.how == "unresolved"]
        if self.language == "jvm":
            lines = _Lines(self.root)
            names = {
                t
                for e in repo + unresolved
                if (t := _token(lines, e, _SYNTAX[_file_lang(e.file, "jvm")]))
            }
            self.call_names = names | self.extra_call_names
        else:
            self.call_names = (
                _call_names(self.root, repo + unresolved, self.syntax) | self.extra_call_names
            )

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

    def _source_funcs(self) -> dict[tuple[str, str], set[SourceKind]]:
        if self._source_func_kinds is None:
            mapping: dict[tuple[str, str], set[SourceKind]] = {}
            for (path, start, _), skinds in self.kinds.items():
                q = self.file(path).enclosing(start)
                if q:
                    mapping.setdefault((path, q), set()).update(skinds)
            self._source_func_kinds = mapping
        return self._source_func_kinds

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
                if call.receiver in ("self", "this"):
                    wanted_kinds = set(self.classes[cls].source_kinds)
                    sfuncs = self._source_funcs()
                    near = sorted(
                        (
                            e
                            for e in near
                            if e.how == "override"
                            and e.callee_file
                            and e.callee
                            and (sfuncs.get((e.callee_file, e.callee), set()) & wanted_kinds)
                        ),
                        key=lambda e: (e.callee_file or "", e.callee_line or 0, e.callee or ""),
                    )[:MAX_TARGETS]
                else:
                    continue
                if not near:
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
            field_asked: dict[str, set[str]] = {}  # cls -> enclosing call names
            wanted = set()  # the sinks asked about: only their answers are kept
            for key in new:
                cls, path = key[0], key[1]
                arg_names, ret_names, ret_files = names.setdefault(cls, ({}, set(), set()))
                f = self.file(path)
                if len(key) == 5:
                    field_names.setdefault(cls, {}).setdefault(key[4], set()).add(path)
                    owner = min(
                        (
                            c
                            for c in f.calls.values()
                            if c.token
                            and any(
                                a is not None and a[0] <= key[2] and key[3] <= a[1] for a in c.args
                            )
                        ),
                        key=lambda c: c.span[1] - c.span[0],
                        default=None,
                    )
                    if owner is not None:
                        field_asked.setdefault(cls, set()).add(owner.token)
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
                    files = sorted({path for name in batch for path, _ in arg_names[name]})
                    by_flang: dict[str, list[str]] = {}
                    for f in files:
                        by_flang.setdefault(_file_lang(f, self.language), []).append(f)
                    # A row read by the key and handed on as an argument is the
                    # database's, as when it is returned (_DB_READS).
                    reads = _db_reads(frozenset(batch), exact=True)
                    for flang, lfiles in sorted(by_flang.items()):
                        sinks = _arg_sinks(batch, _SYNTAX[flang])
                        rules = self.rules(
                            f"xf-flow{i}-{flang}",
                            cls,
                            sinks,
                            lfiles,
                            real=True,
                            asked=batch,
                            extra=reads,
                            lang=flang,
                        )
                        groups.append((lfiles, rules))
                if ret_names:
                    # Return values get rules of their own, with database reads as
                    # sanitizers (_DB_READS).
                    by_flang = {}
                    for f in sorted(ret_files):
                        by_flang.setdefault(_file_lang(f, self.language), []).append(f)
                    for flang, lfiles in sorted(by_flang.items()):
                        sinks = _return_sinks(ret_names, _SYNTAX[flang])
                        rules = self.rules(
                            f"xf-ret-{flang}",
                            cls,
                            sinks,
                            lfiles,
                            real=True,
                            extra=_DB_READS,
                            lang=flang,
                        )
                        groups.append((lfiles, rules))
            for cls_id, by_field in sorted(field_names.items()):
                files = sorted(set().union(*by_field.values()))
                rules = self.rules(
                    "xf-field",
                    self.classes[cls_id],
                    _field_sinks(set(by_field), self.language),
                    files,
                    real=True,
                    asked=field_asked.get(cls_id, frozenset()),
                )
                groups.append((files, rules))
            hits = self.ask_all(groups)
            if hits is None:
                self.bounded.update(frontier)
                return
            self.asked.update(new)
            for hit in hits:
                if (hit.cls, *hit.sink) in wanted:
                    bucket = self.answers.setdefault((hit.cls, *hit.sink), [])
                    if hit not in bucket:
                        bucket.append(hit)
        field_keys = {key[:4] for key in fields}
        asked = [(key, targets) for key, targets in sorted(args.items())]
        asked += [(key[:4], targets) for key, targets in sorted(fields.items())]
        if self.guard_foreign is not None:
            want = {hit.steps[-1].file for key, _ in asked for hit in self.answers.get(key, [])}
            for (cls, path, qualname), _ in returns.items():
                f = self.file(path)
                if any(
                    self.answers.get((cls, path, *sp))
                    for sp, q in f.returns.items()
                    if q == qualname
                ):
                    want.add(path)
            self.guard_foreign.ensure(want)
        for key, targets in asked:
            for hit in self.answers.get(key, []):
                # A caller that exits unless the argument passed a closed-shape check
                # hands the callee only checked values, as a helper does its result.
                if (key in args or key in field_keys) and guarded(
                    self.guard_repo,
                    list(hit.steps),
                    self.classes[key[0]].cwe,
                    foreign=self.guard_foreign,
                ):
                    continue
                # An argument's sources are in its own function, so they share its context.
                for target in targets:
                    node = self.origin(hit, target[5], target[6] if target[1] == "arg" else "")
                    if node is not None:
                        self.link(node, target, hit.steps, None)
                        self.arrive(node)
        for (cls, path, qualname), results in sorted(returns.items()):
            f = self.file(path)
            spans = sorted(sp for sp, q in f.returns.items() if q == qualname)
            # A result followed for one field, and a return value that is a constructor
            # or object literal fixing that field: the field's value is asked about instead.
            built = set()
            for at in spans:
                for result, e in results:
                    if not result[7]:
                        continue
                    if self.language in ("typescript", "javascript"):
                        values = self.ts_fields.field_values(path, at, result[7])
                        if values is None:
                            continue
                        built.add((at, result))
                        for fname, vspan in values:
                            field_node = (
                                cls,
                                "field",
                                path,
                                *vspan,
                                (*result[5], tuple(result[2:5])),
                                fname,
                            )
                            self.link(field_node, result, (), e)
                            self.reach(field_node)
                        continue
                    value = self.py_fields.field_value(path, qualname, at, result[7])
                    if value is None:
                        continue
                    built.add((at, result))
                    if value:
                        arg = (cls, "arg", path, *value, (*result[5], tuple(result[2:5])), "")
                        self.link(arg, result, (), e)
                        self.reach(arg)
            hits = [(sp, h) for sp in spans for h in self.answers.get((cls, path, *sp), [])]
            for at, hit in hits:
                # A helper that exits unless the value it returns passed a closed-shape
                # check returns only checked values.
                if guarded(
                    self.guard_repo,
                    list(hit.steps),
                    self.classes[cls].cwe,
                    foreign=self.guard_foreign,
                ):
                    continue
                for result, e in results:
                    # Only the return values at the result's own position, if both known.
                    i = result[6]
                    if (i >= 0 and f.positions.get(at, i) != i) or (at, result) in built:
                        continue
                    # Inside the callee, remember the call it must return to.
                    node = self.origin(
                        hit,
                        (*result[5], tuple(result[2:5])),
                        result[7] if self.language == "python" else "",
                    )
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
                elif edge.how == "dispatch" and (edge.file, edge.line) not in seen:
                    seen.add((edge.file, edge.line))
                    assumptions.append(
                        Assumption(
                            kind="dispatch-call",
                            file=edge.file,
                            line=edge.line,
                            detail=f"call through a function table taken to run {edge.callee}",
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

    def src_for(self, cls: BugClass, files: list[str], lang: str | None = None) -> list[dict]:
        if self.reads:
            file_set = set(files)
            local_reads = [r for r in self.reads if r.file in file_set]
            return stores.source_patterns(local_reads) if local_reads else []
        return super().src_for(cls, files, lang)

    def extra_sources(self, group: str, extra: tuple[dict, ...]) -> tuple[dict, ...]:
        # The store reads are this walk's real sources: nothing else starts a chain.
        return () if group == "src" and self.reads else extra

    def sinks(self, cls: BugClass) -> list[dict]:
        return stores.sink_patterns(self.writes[cls.id]) if self.writes else super().sinks(cls)

    def sink_nodes(self, hit: _Hit) -> list[tuple]:
        if not self.writes:
            return super().sink_nodes(hit)
        return [(hit.cls, "sink", w.file, w.start, w.end) for w in self.wrote(hit.cls, hit.sink)]

    def wrote(self, cls: str, at: tuple[str, int, int]) -> list[stores.Access]:
        return _meeting(self.writes.get(cls, []), at)

    def origin(self, hit: _Hit, ctx: tuple, want: str = "") -> tuple | None:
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
        return super().origin(hit, ctx, want)

    def run(self) -> None:
        if not self.kinds:
            return
        self.prune()
        self.walk(
            sorted({path for path, _ in self.near} | {path for path, _, _ in self.kinds}),
            real=True,
        )


def _matching_reads(reads: list[stores.Access], writes: list[stores.Access]) -> list[stores.Access]:
    return [r for r in reads if any(stores.match(w.key, r.key) for w in writes)]


def _reached_sinks(walk: _Walk) -> set[tuple]:
    """Sink nodes reachable from `walk.sources` without materializing flow chains."""
    seen = set(walk.sources)
    queue = deque(seen)
    sinks: set[tuple] = set()
    while queue:
        node = queue.popleft()
        for target in walk.out.get(node, ()):
            if target[1] == "sink":
                sinks.add(target)
            elif target not in seen:
                seen.add(target)
                queue.append(target)
    return sinks


def _accesses(
    root: Path, ruleset: RuleSet, ts_tables: dict[str, dict] | None = None
) -> tuple[list[stores.Access], list[stores.Access]]:
    """The store writes, Python's and those in the TypeScript resolver's tables, and the
    Python reads some write could have filled."""
    foreign = stores.ts_writes(ts_tables or {}, ruleset.stores)
    files = opengrep.sources(root, {"python"})
    writes, reads = stores.index(root, files, ruleset.stores, foreign) if files else ([], [])
    writes = sorted({*writes, *foreign})
    return writes, _matching_reads(reads, writes)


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
    ts: tuple[list[CallEdge], set[str], dict[str, dict]] | None = None,
) -> tuple[list[Finding], set, int]:
    """Findings through stores, and the walks' unresolved calls and bounds hit.

    Backward, as the call walk is: first which reads of a store some write could have
    filled reach a sink of each class, then, for those reads only, whether a real
    source reaches a write of the same key under that class's sanitizers. A store
    with no tainted write is no source, so most store reads never count. `classes`
    and `sites` replace the ruleset's classes and their sinks (dep_flows). `ts` is the
    TypeScript resolver's (edges, opaque calls, tables): the writes in those files are
    walked in TypeScript, from its own real sources, with its own sanitizers."""
    ts_tables = ts[2] if ts else {}
    writes, reads = accesses or _accesses(root, ruleset, ts_tables)
    classes = [
        c
        for c in (ruleset.classes if classes is None else classes)
        if c.language == "python" and SourceKind.store in c.source_kinds
    ]
    if not reads or not classes or not (kinds or ts_tables):
        return [], set(), 0
    pre_unresolved: set = set()
    py_writes = [w for w in writes if w.file not in ts_tables]
    ts_writes = [w for w in writes if w.file in ts_tables]
    if py_writes:
        if not kinds:
            writes = ts_writes
            reads = _matching_reads(reads, writes)
        else:
            pre_kinds = sorted(
                {k for c in classes for k in c.source_kinds if k != SourceKind.store}
            )
            if pre_kinds:
                # Zero-sanitizer over-approximation: a write that no real source reaches
                # even without sanitizers cannot taint any store read, so skip rwalk for it.
                pseudo_pre = BugClass.model_construct(
                    id="store-write-precheck",
                    language="python",
                    cwe="CWE-0",
                    base_severity=Severity.low,
                    sink_class="store-write-precheck",
                    source_kinds=pre_kinds,
                    message="store write precheck",
                    sinks=[],
                )
                prewalk = _StoreWalk(
                    root,
                    ruleset,
                    edges,
                    opaque,
                    timeout,
                    [pseudo_pre],
                    writes={pseudo_pre.id: py_writes},
                    kinds=kinds,
                )
                prewalk.run()
                if not prewalk.bounded:
                    reached: set[stores.Access] = set()
                    for sink in _reached_sinks(prewalk):
                        reached.update(prewalk.wrote(pseudo_pre.id, sink[2:5]))
                    writes = sorted({*ts_writes, *reached})
                    reads = _matching_reads(reads, writes)
                    if not reads:
                        pre_unresolved |= prewalk.unresolved
    if not reads:
        return [], pre_unresolved, 0
    rwalk = _StoreWalk(root, ruleset, edges, opaque, timeout, classes, reads=reads)
    rwalk.sites = sites
    rwalk.run()
    at = {(r.file, r.start, r.end): r for r in reads}
    found = [(at[src[2:5]], src, sink, steps, a) for src, sink, steps, a in rwalk.chains()]
    unresolved = pre_unresolved | set(rwalk.unresolved)
    bounded_set = set(rwalk.gaps())
    wanted: dict[str, set[stores.Access]] = {}  # pseudo-class id -> writes
    for read, src, *_ in found:
        pairs = {w for w in writes if stores.match(w.key, read.key)}
        wanted.setdefault(f"{src[0]}--store", set()).update(pairs)
    if not wanted:
        return [], unresolved, len(bounded_set)
    by_id = {c.id: c for c in classes}
    tainted: dict[tuple[str, stores.Access], tuple] = {}  # (class, write) -> first chain
    for lang in ("python", "typescript"):
        part = {
            cid: sorted(w for w in ws if (w.file in ts_tables) == (lang == "typescript"))
            for cid, ws in wanted.items()
        }
        part = {cid: ws for cid, ws in part.items() if ws}
        if not part:
            continue
        pseudo = [
            by_id[cid.removesuffix("--store")].model_copy(update={"id": cid, "language": lang})
            for cid in sorted(part)
        ]
        if lang == "python":
            wwalk = _StoreWalk(
                root, ruleset, edges, opaque, timeout, pseudo, writes=part, kinds=kinds
            )
        else:
            ts_edges, ts_opaque, _ = ts
            wwalk = _StoreWalk(
                root,
                ruleset,
                ts_edges,
                ts_opaque,
                timeout,
                pseudo,
                writes=part,
                language="typescript",
                tables=ts_tables,
            )
            wwalk.search()  # its real sources: `kinds` are Python's
        wwalk.run()
        unresolved |= wwalk.unresolved
        bounded_set |= wwalk.gaps()
        chains = list(wwalk.chains())
        if wwalk.guard_foreign is not None:
            wwalk.guard_foreign.ensure(steps[-1].file for _, _, steps, _ in chains if steps)
        for src, sink, steps, a in chains:
            cls = by_id[src[0].removesuffix("--store")]
            # A write behind a check that rejects bad values stores only checked ones.
            if guarded(wwalk.guard_repo, steps, cls.cwe, foreign=wwalk.guard_foreign):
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
        # A row read whole (rowan2.stores' sql `Model(**row)`) carries every column it
        # selected, so the code may use one the tainted write did not fill.
        whole = read.shape == "name" and len(read.key.names or ()) > 1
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
        if guess or whole:
            detail = f"{read.store}: read of {read.key} paired with the write of {write.key}"
            if whole and not guess:
                detail += ", though the row is read whole and may be used for another column"
            extra.append(
                Assumption(kind="store-key-match", file=read.file, line=read.line, detail=detail)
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
    return out, unresolved, len(bounded_set)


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
        self.near = self.down_closure(set(self.funcs))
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
    language: str = "python",
    tables: dict[str, dict] | None = None,
) -> tuple[dict[tuple[str, str], tuple[BugClass, list[FlowStep], list]], int]:
    """For each (file, qualname) in `funcs` whose parameter reaches a sink of one of
    `classes`: that class, the flow steps from the parameter to the sink, and the
    assumptions made. One chain per function: the most severe class, then the
    first chain found. With it, the resource bounds the walk hit (for coverage).
    `tables` are the resolver's offset tables, for a language other than Python."""
    if not funcs:
        return {}, 0
    root = Path(root).resolve()
    if isinstance(edges, Demand):
        try:
            edges.down(funcs)
        except LangserverError:  # what was resolved is kept; the rest counts as unresolved
            edges[:] = edges.resolver.edges()
    walk = _PrivilegeWalk(
        root, ruleset, edges, opaque, timeout, classes, language, tables, funcs=funcs
    )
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


def fold_routes(ruleset: RuleSet, findings: list[Finding]) -> list[Finding]:
    """The findings with each one read back from an http_route store folded into the
    http_input finding of the same class at its sink, when there is one: a handler's
    parameter is already a source, so the client in this repo is no second finding.
    That one keeps its fingerprint, with or without the client, and takes the flow
    from the client when the store finding makes no assumption of its own."""
    routes = tuple(f"read back from {s.id} " for s in ruleset.stores if s.kind == "http_route")

    def at(f: Finding) -> tuple:
        return f.rule.rsplit(".", 1)[0], f.sink.file, f.sink.line

    routed = [
        f
        for f in findings
        if f.source_kind == SourceKind.store
        and any((s.note or "").startswith(routes) for s in f.flow)
    ]
    inputs = {at(f) for f in findings if f.source_kind == SourceKind.http_input}
    folded = {id(f) for f in routed if at(f) in inputs}
    flows = {}
    for f in routed:
        if not f.assumptions:
            flows.setdefault(at(f), f.flow)
    out = []
    for f in findings:
        if id(f) in folded:
            continue
        if f.source_kind == SourceKind.http_input and at(f) in flows:
            f = f.model_copy(update={"flow": flows.pop(at(f))})
        out.append(f)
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
    ts: tuple[list[CallEdge], set[str], dict[str, dict]] | None = None,
    opaque_by_lang: dict[str, set[str]] | None = None,
) -> tuple[list[Finding], Stats]:
    """Findings through calls for the repo at root, leaving out any chain an in-file
    finding already reports (same rule, source and sink). `opaque` is opaque_calls()
    for these edges, and the in-file scan must have run with opaque_sanitizers(opaque).
    `tables` are the resolver's offset tables, for a language other than Python.
    `search` is demand()'s, when the edges came from it. `ts`, for Python: the
    TypeScript resolver's (edges, opaque calls, tables), whose store writes Python
    reads back (_second_order)."""
    root = Path(root).resolve()
    walk = _Walk(
        root,
        ruleset,
        edges,
        opaque,
        timeout,
        language=language,
        tables=tables,
        opaque_by_lang=opaque_by_lang,
    )
    accesses = None
    if search is None:
        files = walk.search()
    else:
        files, accesses = search.files, (search.writes, search.reads)
        walk.kinds = {at: set(k) for at, k in search.kinds.items()}
        walk.bounded |= search.bounded
        walk.extra_call_names |= search.extra_call_names
    stored, unresolved, bounded = [], set(), 0
    if language == "python":  # the store specs are Python's
        # The store walks need only the source search, so they run beside the call walk.
        kinds = {at: set(k) for at, k in walk.kinds.items()}
        with ThreadPoolExecutor(max_workers=1) as pool:
            second = pool.submit(
                _second_order, root, ruleset, edges, opaque, timeout, kinds, accesses, ts=ts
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
    search: Search | None,
    edges: list[CallEdge],
    targets: dict[str, list[CallEdge]],
    language: str = "python",
    tables: dict[str, dict] | None = None,
) -> tuple[dict[str, list[DepFlow]], Stats]:
    """For each library function in `targets` (its qualified name -> the resolved calls
    to it), the chains from a real source, in the same file or across files, or from a
    store read some tainted write could have filled, to any argument of one of those
    calls. The same walks as analyze(), each function a class whose only sinks are the
    arguments of its calls: a parameter that reaches one asks what its callers pass,
    and so on (rowan2.deps). `search` is demand()'s; `edges` every edge resolved since,
    so the opaque calls are worked out again for them. A call whose name cannot be read
    at its site counts in calls_unresolved. For TypeScript or Go, `search` is None and
    the source search runs here, `tables` are the resolver's, and stores are not
    followed (the store walks are Python's)."""
    root = Path(root).resolve()
    if not targets or (search is not None and not search.kinds):
        return {}, Stats()
    syntax, lines = _SYNTAX[language], _Lines(root)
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
                language=language,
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
    opaque = opaque_calls(root, edges, ruleset, language)
    walk = _Walk(root, ruleset, edges, opaque, timeout, classes, language, tables)
    walk.sites = sites
    if search is None:
        walk.search()
    else:
        walk.kinds = {at: set(k) for at, k in search.kinds.items()}
    kinds = {at: set(k) for at, k in walk.kinds.items()}
    stored, unresolved, bounded = [], set(), 0
    # The store walks need only the source search, so they run beside the call walk.
    with ThreadPoolExecutor(max_workers=1) as pool:
        second = None
        if search is not None:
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
        if second is not None:
            stored, unresolved, bounded = second.result()
    out: dict[str, list[DepFlow]] = {}
    for src, _, steps, assumptions in walk.chains():
        out.setdefault(callee_of[src[0]], []).append((SourceKind(src[5]), steps, assumptions))
    for f in stored:
        flow = (SourceKind.store, list(f.flow), list(f.assumptions))
        out.setdefault(callee_of[f.rule.split(".")[0]], []).append(flow)
    unresolved |= walk.unresolved | unread
    bfiles = tuple(node[2] if len(node) > 2 else "" for node in sorted(walk.gaps(), key=str))
    stats = Stats(len(unresolved), len(bfiles) + bounded, frozenset(unresolved), bfiles)
    return out, stats


# ---------------------------------------------------------------------------
# Resolution on demand
# ---------------------------------------------------------------------------


_PYDANTIC_AI_CTORS = frozenset({"pydantic_ai.Agent", "pydantic_ai.agent.Agent"})


_ROUTE_METHODS = frozenset(("get", "post", "put", "patch", "delete", "api_route"))
_NUMERIC = frozenset(("int", "float", "bool"))
_INJECTED = frozenset(("Depends", "Security"))
_REQUEST_MARKS = frozenset(("Query", "Body", "Form", "Header", "Cookie"))


def _body_models(repo: stores._Repo) -> dict[tuple[str, int, int], set[SourceKind]]:
    """FastAPI route parameters typed with a Pydantic model the py-fastapi-body-model
    source cannot see: one imported from another repo module, as a schemas module
    holds them, one that subclasses another repo model, or one wrapped as
    `Annotated[Model, Query()]`. A field the model (or a model
    it extends) declares as int, float or bool is no source, since Pydantic has already
    checked it, but the whole parameter is marked: a handler that uses a number field
    and a string field of one body gets both as sources, where that rule has only the
    string one."""
    seen: dict[tuple[str, str], frozenset[str] | None] = {}

    def find_class(
        mod: stores._Module, expr: ast.AST
    ) -> tuple[stores._Module, ast.ClassDef] | None:
        for _ in range(4):  # through re-exports, as resolve_kind follows them
            qual = repo.canonical(repo.qualify(mod, expr))
            if not qual or "." not in qual:
                return None
            modname, _, name = qual.rpartition(".")
            nxt = repo.module(modname)
            if nxt is None:
                return None
            node = nxt.defs.get(name)
            if isinstance(node, ast.ClassDef):
                return nxt, node
            if name not in nxt.imports:
                return None
            mod, expr = nxt, ast.Name(id=name)
        return None

    def numeric(mod: stores._Module, cls: ast.ClassDef) -> frozenset[str] | None:
        """The model's int, float and bool fields, or None when it is no Pydantic model."""
        key = (mod.name, cls.name)
        if key in seen:
            return seen[key]
        seen[key] = None  # a class that reaches itself is no model
        inherited: set[str] | None = None
        for base in cls.bases:
            if repo.qualify(mod, base) in _BASE_MODELS:
                inherited = inherited or set()
                continue
            parent = find_class(mod, base)
            got = numeric(*parent) if parent else None
            if got is not None:
                inherited = (inherited or set()) | got
        if inherited is None:
            return None
        declared = {
            s.target.id: isinstance(s.annotation, ast.Name) and s.annotation.id in _NUMERIC
            for s in cls.body
            if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)
        }
        out = frozenset(
            {f for f in inherited if f not in declared} | {f for f, n in declared.items() if n}
        )
        seen[key] = out
        return out

    def model(mod: stores._Module, ann: ast.AST | None) -> frozenset[str] | None:
        # Annotated[Model, Query()] binds the model from the request (FastAPI's query,
        # form, header and cookie parameter models); under Depends it is injected.
        marked = False
        if isinstance(ann, ast.Subscript) and (_dotted(ann.value) or [""])[-1] == "Annotated":
            elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else []
            marks = {(_dotted(e.func) or [""])[-1] for e in elts[1:] if isinstance(e, ast.Call)}
            if not marks & _REQUEST_MARKS:
                return None
            ann, marked = elts[0], True
        if isinstance(ann, ast.Subscript) and (_dotted(ann.value) or [""])[-1] == "Optional":
            ann = ann.slice
        elif isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            sides = [
                s
                for s in (ann.left, ann.right)
                if not (isinstance(s, ast.Constant) and s.value is None)
            ]
            ann = sides[0] if len(sides) == 1 else None
        if not isinstance(ann, (ast.Name, ast.Attribute)):
            return None
        found = find_class(mod, ann)
        if found is None:
            return None
        same_file = found[0] is mod and any(
            repo.qualify(mod, b) in _BASE_MODELS for b in found[1].bases
        )
        if same_file and not marked:
            return None  # py-fastapi-body-model has it already
        return numeric(*found)

    kinds: dict[tuple[str, int, int], set[SourceKind]] = {}
    for mod in repo.mods.values():
        for func, _ in stores._functions(mod.tree):
            if not any(
                isinstance(d, ast.Call)
                and isinstance(d.func, ast.Attribute)
                and d.func.attr in _ROUTE_METHODS
                for d in func.decorator_list
            ):
                continue
            args = func.args
            positional = [*args.posonlyargs, *args.args]
            defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
            params = {}
            pairs = [
                *zip(positional, defaults, strict=True),
                *zip(args.kwonlyargs, args.kw_defaults, strict=True),
            ]
            for p, default in pairs:
                if (
                    isinstance(default, ast.Call)
                    and (_dotted(default.func) or [""])[-1] in _INJECTED
                ):
                    continue
                fields = model(mod, p.annotation)
                if fields is not None:
                    params[p.arg] = (p, fields)
            if not params:
                continue
            # A hit starts at the parameter, as with tool parameters above, so the whole
            # parameter is the source, not each use. It is one only when some use is not
            # a number field: the parameter itself, or a field of another type.
            parent = {
                c: n for stmt in func.body for n in ast.walk(stmt) for c in ast.iter_child_nodes(n)
            }
            used = set()
            for stmt in func.body:
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Name) and node.id in params:
                        use = parent.get(node)
                        field_read = isinstance(use, ast.Attribute) and use.value is node
                        if not (field_read and use.attr in params[node.id][1]):
                            used.add(node.id)
            for name in used:
                p = params[name][0]
                start = mod.starts[p.lineno - 1] + p.col_offset
                name_end = start + len(p.arg.encode("utf-8"))
                kinds.setdefault((mod.rel, start, name_end), set()).add(SourceKind.http_input)
                kinds.setdefault((mod.rel, *mod.span(p)), set()).add(SourceKind.http_input)
    return kinds


def _cross_module_sources(
    root: Path, files: list[str], ruleset: RuleSet
) -> tuple[dict[tuple[str, int, int], set[SourceKind]], set[str]]:
    """Tool parameters and agent run calls whose MCP server or Pydantic AI agent
    was constructed in another repo module and imported here (issue #44), passed into
    a helper function, or registered indirectly via `mcp.tool(...)(fn)`, `mcp.tool(fn)`,
    or `mcp.add_tool(fn)`. MCP servers are what the mcp_tool store specs build."""
    servers = [
        re.compile(r) for s in ruleset.stores if s.kind == "mcp_tool" for r in s.shapes["servers"]
    ]
    repo = stores._Repo(root, files)
    kinds = _body_models(repo)
    _, targets, llm_calls = stores.scan_tool_registrations(repo, servers, _PYDANTIC_AI_CTORS)
    for target_mod, target_func, is_method, skip_type in targets:
        params = stores._positional(target_func, is_method) + list(target_func.args.kwonlyargs)
        for p in params:
            if p.annotation is not None:
                ann = _dotted(_unsubscript(p.annotation)) or []
                if ann and ann[-1] == skip_type:
                    continue
            start = target_mod.starts[p.lineno - 1] + p.col_offset
            name_end = start + len(p.arg.encode("utf-8"))
            kinds.setdefault((target_mod.rel, start, name_end), set()).add(SourceKind.tool_param)
            kinds.setdefault((target_mod.rel, *target_mod.span(p)), set()).add(
                SourceKind.tool_param
            )
    call_names: set[str] = set()
    for rel, start, end, attr in llm_calls:
        kinds.setdefault((rel, start, end), set()).add(SourceKind.llm_output)
        call_names.add(attr)
    return kinds, call_names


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
    extra_call_names: frozenset[str] = frozenset()


class Demand(list):
    """The call edges of a repo resolved on demand: the calls the walks can follow from
    the functions asked about so far. A walk that starts from functions found later, an
    agent's tools, asks for theirs first (privileged)."""

    def __init__(self, resolver: Resolver, nested=None):
        super().__init__()
        self.resolver = resolver
        self._nested = nested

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
        """Resolve the calls made in these functions, their lexically nested functions
        (when `nested` is provided), and their callees, at any depth."""
        near, todo = set(funcs), set(funcs)
        while todo:
            called = self.resolver.calls_in(todo)
            next_todo = {(e.callee_file, e.callee) for e in called if e.callee_file and e.callee}
            if self._nested is not None:
                for path, q in todo:
                    next_todo.update((path, child) for child in self._nested(path, q))
            todo = next_todo - near
            near |= todo
        self[:] = self.resolver.edges()


def demand(
    root: Path,
    ruleset: RuleSet,
    resolver: Resolver,
    timeout: int = 600,
    ts_tables: dict[str, dict] | None = None,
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
    writes, reads = _accesses(root, ruleset, ts_tables)
    starts = set()
    for path, start, _ in [*sorted(walk.kinds), *((r.file, r.start, r.end) for r in reads)]:
        qualname = walk.file(path).enclosing(start)
        if qualname:
            starts.add((path, qualname))
    edges = Demand(resolver, nested=lambda path, q: walk.file(path).nested(q))
    edges.reach(starts)
    return edges, Search(
        files,
        walk.kinds,
        frozenset(walk.bounded),
        writes,
        reads,
        frozenset(walk.extra_call_names),
    )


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
