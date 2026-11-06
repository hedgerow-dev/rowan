# Dependency reachability through libraries

Status: built 2026-11-03 (rowan2.summaries, rowan2.deps._through_libraries), not yet deployed.

## The problem

Rowan resolves the repo's own calls. When the vulnerable function of a dependency is
only called by another installed library (httpx calls anyio's `connect_tcp`), the repo
calls nothing vulnerable directly, so since #72 such a CVE reports
`dependency_may_call` and stays at full severity. That is honest, but on the mini on
2026-11-02 it covered 328 of 441 not-checked CVEs: reachability now helps only for
packages a repo uses directly.

Measured in the spike (spikes/transitive-2026-11-02/RESULTS.md):

* Rowan's resolver, run over a library's installed code, traced httpx's public
  `AsyncClient.get/post/send/...` down to `anyio.connect_tcp` in 2 s, through httpcore's
  backend classes (override edges), with no unresolved calls.
* Run naively over every library that imports anyio in ai-red's environment at once:
  4 minutes, 2.2 GB. So: one library at a time, cached.
* The lockfile's dependency graph misses real users (httpcore imports anyio without
  declaring it), so users are found by their imports.

## What it computes

A **summary** of a library P (one installed distribution at one version) for a set of
target functions T in other packages: the public functions of P that reach one of T
through P's own resolved calls, each with its path. Public is as the pack builder
defines it (`definitions` in scripts/build_vuln_symbols.py, moved into rowan2): no
leading underscore in the module path or the names (bar `__init__`), and listed in
`__all__` when the module sets it.

For one advisory, vulnerable package V, functions F:

1. **Importers.** The installed distributions, other than V, with a `.py` file that
   imports V's top-level module (`import v`, `from v...`). Read from the environment's
   site-packages through the distributions' RECORD files: nothing is imported or run.
2. **Level 1.** For each importer P: copy its top-level packages to a private
   directory (so module names are right), start the resolver there with the repo's
   interpreter, ask the calls written with F's names in P's files that import V, keep
   those that resolve to F, then walk back inside P (`entry_points`, at most DEPTH = 6
   calls) to P's public functions. A call written with F's name that does not resolve
   leaves P **incomplete**.
3. **Levels 2 and 3.** The importers of each P whose summary is not empty, with
   targets that summary's functions, the same way. At most LEVELS = 3 and
   MAX_LIBRARIES = 16 per advisory; past either bound the advisory is incomplete.
4. **The repo.** Every function a summary found becomes a symbol of the advisory
   (source `dependency`, `via` the path through the libraries), and the repo's calls
   are matched as for any symbol. A call to `httpx.AsyncClient.get` is then a call
   into anyio's vulnerable function.

## Reachability codes

* `called` / `traced`: as now, including through a library (the note names the path:
  "calls httpx.AsyncClient.get, which reaches anyio.connect_tcp through httpcore").
* `no_resolved_call`: the repo calls none of F nor any summary function, and every
  importer at every level was summarized completely. The same standard as for the
  repo's own calls: a call the resolver cannot follow is not seen.
* `dependency_may_call`: as now, when any importer was incomplete, not analysable (no
  Python source, the resolver failed) or past a bound.

So the dashboard only lowers a CVE when Rowan followed every library that could call
the function and found no path from the repo.

## Cache

A summary is cached per (distribution, version, the sorted target set, resolver
version) in Rowan's cache directory, as JSON: the functions and paths, and whether it
was complete. Library code does not change between scans of the same lock, so a
nightly scan after the first computes nothing.

## Evidence and bounds

A path through a library is resolved calls, so `called` keeps its tier
(artifact-verified). Edges guessed by name or override in a library count, as they
do in the pack's callgraph entries, but make the symbol low confidence. Severity rules
are unchanged.

Measured on the mini, ai-red's environment (296 packages), 2026-11-03, with no
budget: a cold scan took 55 minutes (production Rowan: 10.7) at 2.3 GB, a warm one
3.3 minutes; 191 summaries at about 14 s each. 37 CVEs moved from
`dependency_may_call` to `no_resolved_call` and one to `called`.

So a scan takes at most MAX_SUMMARIES = 40 summaries that start the resolver, cached
or not, so a warm scan gives exactly the cold scan's answer (a time budget would make
the report depend on the machine and the cache). A library none of whose files that
import the package name a target needs no resolver: its summary is empty and complete
and takes no budget. That is decided from the files alone, so it does not depend on
the cache either.

Packages are walked cheapest first: by how many of their direct importers need the
resolver, then by their most severe advisory. Ordered most severe first, the budget
went to packages with many importers (Pillow), was spent part-way through their walks,
and settled nothing (ai-red, 2026-11-04: 22.5 minutes cold, no CVE settled). A package
the budget stops stays `dependency_may_call` and counts as a bound hit in the
`dependencies` coverage. Each vulnerable package is walked once for all its
advisories.

The budget of 40 was chosen from a curve (ai-red, 2026-11-05, cheapest first, budget
raised to 80 and logged per package). Every package that settled did so within 36
summaries (ecdsa, oauthlib, pyasn1, langchain, plus four that needed none). The next
44 went to fsspec, anyio, pyjwt and filelock, none of which settled (anyio alone took
83 minutes), so 80 settled exactly what 40 did: 35 CVEs to `no_resolved_call`, and
7 the old rule called safe back to `dependency_may_call`. The scan's file checks are
cached per library, so a warm scan with 40 takes 4.4 minutes (5.4 before that
cache; a cold one took 41 minutes, measured before it).

## Not in scope

* Calls made from C extensions or Rust bindings (cryptography).
* Calls through `getattr`, plugin registries or entry points.
* Libraries not installed in the environment (the import scan only sees installed
  code).

## Steps, each with its check

1. Move `definitions` and `entry_points` into rowan2 (the script imports them).
   Check: the pack builder's tests still pass; the shipped pack rebuilds byte-identical
   with `--offline` from the same cache.
2. Importers of a package in an environment. Check: unit tests on stub site-packages;
   on the spike venv, anyio's importers include httpx and httpcore.
3. One library's summary (first hop plus walk back). Check: stub library tests
   (resolved, unresolved, private-only path); the spike's httpx chain reproduced.
4. Levels up to the repo, new symbols, reachability codes. Check: positive and negative
   controls with two-level stub chains, and an incomplete one.
5. Cache. Check: a second scan computes no summary (counted), same output.
6. Measure on the mini (cold and warm, ai-red and blackthorn), then deploy and compare
   the not-checked count with 441.
