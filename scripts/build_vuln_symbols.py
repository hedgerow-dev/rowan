"""Build rowan2/data/vuln_symbols.json: the vulnerable functions of dependency CVEs,
mined from the advisories' fix commits. Run by Hedgerow, not by users; it uses the
network, rowan2.vulndata reads the result offline.

    python scripts/build_vuln_symbols.py [--offline] [--refresh-osv]

Inputs: OSV's bulk PyPI export, limited to PACKAGES below. For each advisory with a
GitHub fix commit, the commit's .patch and the post-fix copy of each changed Python
file are fetched (github.com and raw.githubusercontent.com, not the API), and the
functions and methods whose body changed are the advisory's symbols. Then
scripts/vuln_symbols_curated.json is added: functions an advisory names that mining
cannot find (C code, no fix commit, a package outside PACKAGES), each entry with its
source link, checked by hand against the package's code and Rowan's resolver, and with
a control test in tests/v2/test_deps.py. Deterministic:
no model decides anything, and every download is cached under .cache/vuln_symbols
(gitignored), so a rerun with --offline gives the same bytes.

Downloaded patches and files are untrusted data. They are only parsed (ast.parse,
never executed) and are cached under hashed names, never under paths they supply.

When: before every release, and at least monthly between them, with --refresh-osv so
the export is current. The header's osv_snapshot is the pack's age. An advisory
published after it gets no symbols: it is still reported (osv.dev is asked live), but
only pattern-only, and its note says the advisory is newer than the pack. Review the
diff of the header's counts before committing: a large drop means fetches failed.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import venv as venv_module
import warnings
import zipfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from packaging.version import InvalidVersion, Version

from rowan2.resolve_py import LangserverError, Resolver

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache" / "vuln_symbols"
OUT = ROOT / "rowan2" / "data" / "vuln_symbols.json"
CURATED = ROOT / "scripts" / "vuln_symbols_curated.json"
OSV_ZIP_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
SCRIPT_VERSION = "2"
USER_AGENT = "rowan-vuln-symbols-builder/1 (+https://github.com/hedgerow-dev)"
DELAY = 0.5  # seconds between uncached requests
MAX_DOWNLOAD = 8 << 20

# The AI and ML packages Rowan users depend on, v1's rowan/core/vuln_functions.py
# keys, the PyPI names of the clean-code corpus repos, and the ai_apps corpus
# dependencies (benchmark/ground_truth/ai_apps/python/pyproject.toml).
PACKAGES = sorted(
    {
        # requested AI/ML and web packages
        "transformers", "torch", "vllm", "gradio", "mlflow", "jinja2", "pyyaml",
        "requests", "urllib3", "aiohttp", "pillow", "lxml", "fastapi", "starlette",
        "django", "flask", "werkzeug",
        # v1 vuln_functions (pickle is stdlib)
        "joblib", "dill", "numpy", "huggingface-hub", "streamlit", "paramiko", "pypdf",
        "pyjwt", "gitpython", "nltk", "msgpack", "diffusers",
        # clean-code corpus
        "letta", "pyautogen", "autogen-agentchat", "autogen-core", "crewai", "haystack-ai",
        "farm-haystack", "ragflow", "llmware", "flashrag", "langflow", "chainlit",
        # ai_apps corpus
        "uvicorn", "openai-agents", "pydantic-ai", "google-adk", "smolagents", "fastmcp",
        "claude-agent-sdk", "semantic-kernel", "sqlalchemy", "httpx",
    }
)  # fmt: skip
# Families: the name itself and every "<prefix>-*" distribution.
PREFIXES = ("langchain", "langgraph", "llama-index")

# Distributions whose import name is not the distribution name.
IMPORT_NAMES = {
    "pyyaml": ["yaml"],
    "pillow": ["PIL"],
    "gitpython": ["git"],
    "pyjwt": ["jwt"],
    "pyautogen": ["autogen"],
    "autogen-agentchat": ["autogen_agentchat"],
    "haystack-ai": ["haystack"],
    "farm-haystack": ["haystack"],
    "google-adk": ["google.adk"],
    "langchain-chatchat": ["chatchat"],
}
# Namespace families: llama-index-vector-stores-duckdb is llama_index.vector_stores.duckdb.
NAMESPACES = {"llama-index": "llama_index", "langgraph": "langgraph"}

SOURCES = [
    {
        "name": "GitHub Advisory Database (GHSA-*)",
        "url": "https://github.com/github/advisory-database",
        "license": "CC-BY-4.0",
    },
    {
        "name": "PyPI Advisory Database (PYSEC-*)",
        "url": "https://github.com/pypa/advisory-database",
        "license": "CC-BY-4.0",
    },
    {
        "name": "OSS-Fuzz vulnerabilities (OSV-*)",
        "url": "https://github.com/google/oss-fuzz-vulns",
        "license": "CC-BY-4.0",
    },
]
ATTRIBUTION = (
    "Advisory identifiers, aliases and fix-commit references come from the OSV.dev PyPI "
    "export (https://osv.dev), which redistributes the advisory databases listed under "
    "'sources', each licensed CC-BY-4.0 (https://creativecommons.org/licenses/by/4.0/). "
    "Changes: records were filtered to the listed packages and reduced to identifiers; "
    "function names were derived by Hedgerow from the public fix commits. Entries with "
    "source 'curated' take their identifiers from the GitHub Advisory Database record "
    "they link to, and their function names were read by Hedgerow from that advisory. "
    "Malicious-package (MAL-*) records are not used."
)

CURATED_METHOD = (
    "source curated: the functions an application calls that the advisory itself names, "
    "read by hand from the GitHub advisory each entry of scripts/vuln_symbols_curated.json "
    "links to, at the module that defines them, and only where Rowan's resolver resolves "
    "a call to them; no callgraph entries"
)

_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_COMMIT_URL = re.compile(
    r"^https?://github\.com/([^/]+)/([^/]+)/(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})(?:[/#?].*)?$"
)
_GITHUB_REPO = re.compile(r"^https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$")
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SKIP_DIRS = {"tests", "test", "testing", "docs", "doc", "examples", "example"}


def norm(name: str) -> str:
    """PEP 503 normalized distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def in_scope(dist: str) -> bool:
    dist = norm(dist)
    return dist in PACKAGES or any(dist == p or dist.startswith(p + "-") for p in PREFIXES)


def module_prefixes(dist: str) -> list[str]:
    """The dotted module paths a distribution's code lives under."""
    dist = norm(dist)
    if dist in IMPORT_NAMES:
        return IMPORT_NAMES[dist]
    found = [dist.replace("-", "_")]
    for family, root in NAMESPACES.items():
        if dist == family:
            found = [root]
        elif dist.startswith(family + "-"):
            words = dist[len(family) + 1 :].split("-")
            for i in range(1, len(words) + 1):
                head, tail = "_".join(words[:i]), "_".join(words[i:])
                found.append(f"{root}.{head}" + (f".{tail}" if tail else ""))
    return found


def module_for(path: str, dist: str) -> str | None:
    """The importable module of a repo file of `dist`, or None when the file is not
    Python, is a test or doc, or is not under one of the distribution's modules."""
    parts = path.split("/")
    name = parts[-1]
    if not name.endswith(".py") or name == "conftest.py":
        return None
    if name.startswith("test_") or name.endswith("_test.py"):
        return None
    parts[-1] = name[:-3]
    if parts[-1] == "__init__":
        parts.pop()
    for prefix in module_prefixes(dist):
        want = prefix.split(".")
        for i in range(len(parts) - len(want) + 1):
            if parts[i : i + len(want)] == want:
                if _SKIP_DIRS & set(parts[:i]) or "tests" in parts[i:]:
                    return None
                return ".".join(parts[i:])
    return None


def parse_patch(text: str) -> dict[str, tuple[dict[int, str], list[tuple[int, str]]]]:
    """Per post-fix path: added lines by new line number, and deleted lines as
    (new line number of the line that follows the deletion, text)."""
    files: dict[str, tuple[dict[int, str], list[tuple[int, str]]]] = {}
    lines = text.split("\n")
    i, current = 0, None
    while i < len(lines):
        line = lines[i]
        i += 1
        if line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ "):
            target = line[4:].split("\t")[0]
            current = None if target == "/dev/null" else target.removeprefix("b/")
            if current is not None:
                files.setdefault(current, ({}, []))
        elif current is not None and (m := _HUNK.match(line)):
            old_left = int(m.group(2) or "1")
            new_left = int(m.group(4) or "1")
            new_no = int(m.group(3))
            added, deleted = files[current]
            while i < len(lines) and (old_left > 0 or new_left > 0):
                body = lines[i]
                i += 1
                if body.startswith("\\"):
                    continue
                tag, rest = body[:1], body[1:]
                if tag == "+":
                    added[new_no] = rest
                    new_no += 1
                    new_left -= 1
                elif tag == "-":
                    deleted.append((new_no, rest))
                    old_left -= 1
                else:  # context; a blank line is a context line whose space was stripped
                    new_no += 1
                    new_left -= 1
                    old_left -= 1
    return files


def _code(text: str) -> bool:
    stripped = text.strip()
    return bool(stripped) and not stripped.startswith("#")


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip())


def changed_functions(
    source: str, added: dict[int, str], deleted: list[tuple[int, str]]
) -> set[str]:
    """Qualnames (relative to the module) of the functions and methods whose body or
    decorators changed. Signature, docstring, comment and blank-line changes do not
    count. A change inside a nested function counts for the function that holds it,
    the one that can be imported."""
    defs = []  # (qualname, first line, signature lines, body lines, docstring lines, col)

    def walk(node: ast.AST, prefix: list[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                walk(child, [*prefix, child.name])
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                first = min([d.lineno for d in child.decorator_list] + [child.lineno])
                body = child.body[0]
                body_start = max(body.lineno, child.lineno)
                doc = range(0)
                if (
                    isinstance(body, ast.Expr)
                    and isinstance(body.value, ast.Constant)
                    and isinstance(body.value.value, str)
                ):
                    doc = range(body.lineno, body.end_lineno + 1)
                signature = range(child.lineno, body_start)
                defs.append(
                    (
                        ".".join([*prefix, child.name]),
                        first,
                        signature,
                        range(first, child.end_lineno + 1),
                        doc,
                        child.col_offset,
                    )
                )
            else:
                walk(child, prefix)

    with warnings.catch_warnings():  # old code trips SyntaxWarnings: not ours to report
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source)
    walk(tree, [])
    found = set()
    for qualname, first, signature, span, doc, col in defs:
        for no, text in added.items():
            if no in span and no not in signature and no not in doc and _code(text):
                found.add(qualname)
        for no, text in deleted:
            if not _code(text) or (no - 1 in doc and no in doc):
                continue
            inside = first <= no - 1 and no <= span.stop - 1 and no not in signature
            at_end = no - 1 == span.stop - 1 and _indent(text) > col
            if inside or at_end:
                found.add(qualname)
    return found


def fix_commits(record: dict) -> set[tuple[str, str, str]]:
    """(owner, repo, sha) of the GitHub fix commits a record references."""
    found = set()
    for ref in record.get("references") or []:
        m = _COMMIT_URL.match(str(ref.get("url", "")))
        if m:
            found.add((m.group(1), m.group(2).removesuffix(".git"), m.group(3).lower()))
    for affected in record.get("affected") or []:
        for rng in affected.get("ranges") or []:
            m = _GITHUB_REPO.match(str(rng.get("repo", "")))
            if rng.get("type") != "GIT" or not m:
                continue
            for event in rng.get("events") or []:
                sha = str(event.get("fixed", "")).lower()
                if _SHA.match(sha):
                    found.add((m.group(1), m.group(2), sha))
    return {c for c in found if all(_NAME.match(n) and n.strip(".") for n in c[:2])}


def osv_symbols(affected: dict) -> set[str]:
    """Symbols an affected[] entry lists: `symbols`, `imports: [{path, symbols}]`, or
    PyPA's `imports: [{modules, attribute}]`."""
    found = set()
    for key in ("ecosystem_specific", "database_specific"):
        spec = affected.get(key)
        if not isinstance(spec, dict):
            continue
        groups = [("", spec.get("symbols"))]
        for imp in spec.get("imports") if isinstance(spec.get("imports"), list) else []:
            if not isinstance(imp, dict):
                continue
            groups.append((str(imp.get("path", "")), imp.get("symbols")))
            modules = imp.get("modules")
            for module in modules if isinstance(modules, list) else []:
                groups.append((str(module), [imp.get("attribute")]))
        for path, symbols in groups:
            for symbol in symbols if isinstance(symbols, list) else []:
                full = f"{path}.{symbol}" if path else str(symbol)
                if _SYMBOL.match(full):
                    found.add(full)
    return found


def mentioned(qualname: str, text: str) -> bool:
    """Whether advisory text names the function: written as code (`.name`, `name(`,
    in backticks), or anywhere when the name cannot be an English word (snake_case
    or camelCase). A constructor is named by its class."""
    parts = qualname.split(".")
    name = parts[-2] if parts[-1] == "__init__" and len(parts) > 1 else parts[-1]
    n = re.escape(name)
    if re.search(rf"(?:[.`]{n}(?!\w)|(?<![\w.]){n}(?:\(|`))", text):
        return True
    distinctive = "_" in name.strip("_") or any(c.isupper() for c in name[1:])
    return distinctive and re.search(rf"(?<!\w){n}(?!\w)", text) is not None


def symbol_match(mined: str, ref: str) -> bool:
    """Whether a mined qualname is the same function as a reference symbol: same last
    name, and the reference's names appear in it in order with the same head (a
    re-export like pkg.Class.m for pkg.sub.Class.m)."""
    m, r = mined.split("."), ref.split(".")
    if m[-1] != r[-1]:
        return False
    if len(r) == 1:
        return True
    if m[0] != r[0]:
        return False
    it = iter(m)
    return all(part in it for part in r)


class Fetcher:
    """Polite cached HTTP GET. A 404 or an oversized body is cached as a marker, so a
    rerun makes the same decision without the network."""

    def __init__(self, offline: bool):
        self.offline = offline
        self.last = 0.0
        self.requests = 0
        self.failures = 0

    def get(self, url: str, path: Path, limit: int = MAX_DOWNLOAD) -> bytes | None:
        marker = path.with_name(path.name + ".missing")
        if path.exists():
            return path.read_bytes()
        if marker.exists() or self.offline:
            return None
        for attempt in range(4):
            wait = self.last + DELAY - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self.last = time.monotonic()
            self.requests += 1
            # https URLs built from fixed github.com and pypi.org templates, or a
            # files.pythonhosted.org URL checked in fetch_release
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
            try:
                with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
                    data = response.read(limit + 1)
            except urllib.error.HTTPError as err:
                # github.com answers 403 for good to a patch holding PDF or
                # PostScript bytes; a rate limit says so
                limited = err.code == 403 and b"rate limit" in err.read(4096).lower()
                if err.code in (403, 404, 410, 451) and not limited:
                    data = None
                elif limited or err.code == 429 or err.code >= 500:
                    retry = err.headers.get("Retry-After", "")
                    time.sleep(int(retry) if retry.isdigit() else 10 * 2**attempt)
                    continue
                else:
                    break
            except (urllib.error.URLError, TimeoutError, OSError):
                time.sleep(5 * 2**attempt)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            if data is None or len(data) > limit:
                marker.write_bytes(b"")
                return None
            path.write_bytes(data)
            return data
        self.failures += 1
        return None


def _key(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def mine_commit(fetcher: Fetcher, owner: str, repo: str, sha: str, dist: str) -> set[str] | None:
    """Fully qualified functions of `dist` whose body the commit changed; None when
    the patch could not be fetched."""
    base = CACHE / "github" / owner / repo
    patch = fetcher.get(
        f"https://github.com/{owner}/{repo}/commit/{sha}.patch", base / f"{sha}.patch"
    )
    if patch is None:
        return None
    text = patch.decode("utf-8", errors="replace")
    head = re.match(r"From ([0-9a-f]{40}) ", text)
    full = head.group(1) if head else sha
    found = set()
    for path, (added, deleted) in sorted(parse_patch(text).items()):
        module = module_for(path, dist)
        if module is None or not (added or deleted):
            continue
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/{full}/{urllib.parse.quote(path)}"
        source = fetcher.get(url, base / full / f"{_key(path)}.py")
        if source is None:
            continue
        try:
            names = changed_functions(source.decode("utf-8", errors="replace"), added, deleted)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        found |= {f"{module}.{name}" for name in names}
    return found


def load_osv(refresh: bool, offline: bool) -> tuple[list[dict], str]:
    """In-scope, non-withdrawn, non-malicious PyPI records, sorted by id, and the
    export's sha256."""
    path = CACHE / "PyPI-all.zip"
    if refresh or not path.exists():
        if offline:
            sys.exit(f"{path} is not cached; run without --offline")
        path.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(OSV_ZIP_URL, headers={"User-Agent": USER_AGENT})  # noqa: S310
        with urllib.request.urlopen(request, timeout=300) as response:  # noqa: S310
            path.write_bytes(response.read())
    data = path.read_bytes()
    records = []
    with zipfile.ZipFile(path) as archive:
        for name in sorted(archive.namelist()):
            if name.startswith("MAL-") or not name.endswith(".json"):
                continue
            record = json.loads(archive.read(name))
            if record.get("withdrawn"):
                continue
            if any(
                in_scope(str(a.get("package", {}).get("name", "")))
                for a in record.get("affected") or []
                if a.get("package", {}).get("ecosystem") == "PyPI"
            ):
                records.append(record)
    return records, hashlib.sha256(data).hexdigest()


def alias_groups(records: list[dict]) -> dict[str, str]:
    """Every id and alias of the records, mapped to its vulnerability's canonical id:
    the lowest CVE id among them, else the lowest id."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            x = parent[x]
        return x

    for record in records:
        ids = [record["id"], *map(str, record.get("aliases") or [])]
        find(ids[0])
        for other in ids[1:]:
            a, b = find(ids[0]), find(other)
            if a != b:
                parent[max(a, b)] = min(a, b)
    members: dict[str, list[str]] = {}
    for x in list(parent):
        members.setdefault(find(x), []).append(x)
    canonical = {}
    for ids in members.values():
        cves = sorted(i for i in ids if i.startswith("CVE-"))
        chosen = cves[0] if cves else min(ids)
        canonical.update({i: chosen for i in ids})
    return canonical


def build(records: list[dict], fetcher: Fetcher) -> tuple[dict, dict, dict]:
    """(symbols by package and advisory, alias map, stats)."""
    canonical = alias_groups(records)
    groups: dict[str, dict] = {}
    for record in records:
        group = groups.setdefault(
            canonical[record["id"]], {"text": [], "commits": set(), "osv": {}, "packages": set()}
        )
        group["text"].append(f"{record.get('summary', '')}\n{record.get('details', '')}")
        group["commits"] |= fix_commits(record)
        for affected in record.get("affected") or []:
            pkg = affected.get("package", {})
            if pkg.get("ecosystem") != "PyPI" or not in_scope(str(pkg.get("name", ""))):
                continue
            dist = norm(str(pkg["name"]))
            group["packages"].add(dist)
            group["osv"].setdefault(dist, set()).update(osv_symbols(affected))

    stats = {
        "advisories": len(groups),
        "advisories_with_fix_commit": 0,
        "fix_commits": 0,
        "fix_commits_unfetched": 0,  # 404, too large, or the network failed
        "advisories_with_symbols": 0,
        "advisories_with_high_symbols": 0,
        "advisories_with_osv_symbols": 0,
        "symbols_high": 0,
        "symbols_low": 0,
    }
    validation = {"osv": [0, 0, 0, 0, 0], "text": [0, 0, 0, 0, 0]}
    table: dict[str, dict[str, list[dict]]] = {}
    mined_cache: dict[tuple, set[str] | None] = {}
    all_commits: set[tuple[str, str, str]] = set()
    for vuln in sorted(groups):
        group = groups[vuln]
        text = "\n".join(sorted(group["text"]))
        commits = sorted(group["commits"])
        stats["advisories_with_fix_commit"] += bool(commits)
        all_commits.update(commits)
        stats["advisories_with_osv_symbols"] += any(group["osv"].values())
        any_symbols = any_high = False
        for dist in sorted(group["packages"]):
            mined: set[str] = set()
            for owner, repo, sha in commits:
                key = (owner, repo, sha, dist)
                if key not in mined_cache:
                    mined_cache[key] = mine_commit(fetcher, owner, repo, sha, dist)
                mined |= mined_cache[key] or set()
            osv = group["osv"].get(dist, set())
            text_refs = set(_text_symbols(text, dist))
            _validate(validation["osv"], mined, osv)
            _validate(validation["text"], mined, text_refs)
            named = 1 <= len(mined) <= 3 and any(mentioned(q, text) for q in mined)
            entries = {q: ("osv", "high") for q in osv}
            for q in sorted(mined - osv):
                high = named or any(symbol_match(q, r) for r in osv)
                entries[q] = ("fix-commit", "high" if high else "low")
            if not entries:
                continue
            any_symbols = True
            for _source, confidence in entries.values():
                stats["symbols_" + confidence] += 1
                any_high |= confidence == "high"
            table.setdefault(dist, {})[vuln] = [
                {"qualname": q, "source": s, "confidence": c}
                for q, (s, c) in sorted(entries.items())
            ]
        stats["advisories_with_symbols"] += any_symbols
        stats["advisories_with_high_symbols"] += any_high
    stats["fix_commits"] = len(all_commits)
    stats["fix_commits_unfetched"] = len({k[:3] for k, v in mined_cache.items() if v is None})
    used = {vuln for advisories in table.values() for vuln in advisories}
    aliases = {i: c for i, c in sorted(canonical.items()) if c in used and i != c}
    report = {}
    for name, (n, mined, mined_hit, refs, refs_hit) in validation.items():
        report[name] = {
            "advisories_compared": n,
            "precision": round(mined_hit / mined, 3) if mined else None,
            "recall": round(refs_hit / refs, 3) if refs else None,
        }
    return table, aliases, {"coverage": stats, "validation": report}


def add_curated(table: dict, aliases: dict, records: list[dict], curated: list[dict]) -> dict:
    """Add CURATED's entries (source "curated", confidence high) to the table and their
    ids to the alias map; return how many advisories and functions the table has from
    them. A function mining already found at high confidence keeps its entry. Entries an
    earlier run added are replaced, so running it again on its own result changes
    nothing."""
    for entry in curated:
        ids, symbols = entry.get("ids") or [], entry.get("symbols") or []
        if not (
            _NAME.match(str(entry.get("package", "")))
            and ids
            and all(_NAME.match(i) for i in ids)
            and symbols
            and all(_SYMBOL.match(q) for q in symbols)
            and str(entry.get("source", "")).startswith("https://")
        ):
            sys.exit(f"{CURATED}: malformed entry {entry!r}")
    # Curated ids join OSV's alias groups, so an advisory OSV knows keeps its canonical id.
    canonical = alias_groups(
        [*records, *({"id": e["ids"][0], "aliases": e["ids"][1:]} for e in curated)]
    )
    # Drop what an earlier run added, so an entry taken out of CURATED leaves the pack.
    for dist, advisories in list(table.items()):
        for vuln, listed in list(advisories.items()):
            listed[:] = [e for e in listed if e["source"] != "curated"]
            if not listed:
                del advisories[vuln]
        if not advisories:
            del table[dist]
    added = set()
    for entry in curated:
        vuln, dist = canonical[entry["ids"][0]], norm(entry["package"])
        listed = table.setdefault(dist, {}).setdefault(vuln, [])
        # A hand-checked function replaces a low-confidence guess at the same name.
        listed[:] = [
            e
            for e in listed
            if not (e["qualname"] in entry["symbols"] and e["confidence"] == "low")
        ]
        known = {e["qualname"] for e in listed}
        for qualname in entry["symbols"]:
            if qualname not in known:
                listed.append({"qualname": qualname, "source": "curated", "confidence": "high"})
        added |= {(dist, vuln, e["qualname"]) for e in listed if e["source"] == "curated"}
        aliases.update({i: c for i, c in canonical.items() if c == vuln and i != vuln})
    return {"advisories": len({k[:2] for k in added}), "symbols": len(added)}


def _text_symbols(text: str, dist: str) -> list[str]:
    """Qualified names of `dist` written as code in the advisory text (v1's
    advisory_functions rule, with this script's import names)."""
    heads = {p.split(".")[0] for p in module_prefixes(dist)}
    spans = re.findall(r"`{1,3}([^`]+)`{1,3}", text)
    names = re.findall(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)", "\n".join(spans))
    return sorted({n for n in names if n.split(".")[0] in heads})


def _validate(counts: list[int], mined: set[str], refs: set[str]) -> None:
    """Accumulate [advisories, mined, mined matching a ref, refs, refs matched]."""
    if not mined or not refs:
        return
    counts[0] += 1
    counts[1] += len(mined)
    counts[2] += sum(any(symbol_match(m, r) for r in refs) for m in mined)
    counts[3] += len(refs)
    counts[4] += sum(any(symbol_match(m, r) for m in mined) for r in refs)


# ---------------------------------------------------------------------------
# Public entry points
#
# A fix commit names the function it changed, which is usually an internal helper
# (yaml.constructor.FullConstructor.find_python_name), while user code calls the
# package's public API (yaml.load). So for each advisory the package is fetched at a
# release the advisory affects, v2's own resolver (rowan2.resolve_py) resolves the
# calls inside it, and every public function or method that reaches one of the
# advisory's functions through resolved calls, in at most DEPTH calls, becomes an
# entry with source "callgraph" and `via`, the rest of the path down to that function.
# ---------------------------------------------------------------------------

PYPI_JSON = "https://pypi.org/pypi/{dist}/{version}/json"
PYPI_FILES = "https://files.pythonhosted.org/"
MAX_RELEASE = 64 << 20  # a larger release file (torch's, vllm's wheels) is not fetched
MAX_MEMBER = 4 << 20  # per unpacked .py file
MAX_UNPACKED = 256 << 20
# Calls from a public function down to the vulnerable one. Measured on the whole pack
# with a bound of 10: 93% of the paths found were 6 calls or fewer, and no advisory had
# an entry point only beyond 6, so 7 to 10 only added more distant entries to advisories
# that already had near ones, while every level asks about more calls.
DEPTH = 6
MAX_MISSES = 10  # releases per distribution that could not be fetched (torch: all too large)
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def affected_versions(records: list[dict]) -> dict[tuple[str, str], set[str]]:
    """(distribution, canonical advisory) -> the versions the advisory lists as affected."""
    canonical = alias_groups(records)
    found: dict[tuple[str, str], set[str]] = {}
    for record in records:
        for affected in record.get("affected") or []:
            pkg = affected.get("package", {})
            if pkg.get("ecosystem") != "PyPI" or not in_scope(str(pkg.get("name", ""))):
                continue
            versions = affected.get("versions")
            key = (norm(str(pkg["name"])), canonical[record["id"]])
            found.setdefault(key, set()).update(
                str(v)
                for v in (versions if isinstance(versions, list) else [])
                if _NAME.match(str(v))
            )
    return found


def _newest(version: str) -> tuple:
    try:
        parsed = Version(version)
    except InvalidVersion:
        return (False, Version("0"), version)
    return (not parsed.is_prerelease, parsed, version)


def next_release(todo: dict[str, set[str]]) -> str:
    """The release to analyse next, of the advisories not yet placed (each mapped to the
    releases it affects and that could still be fetched): the release most of them
    affect, so few are fetched, then a final release over a pre-release, then the
    newest."""
    count = Counter(v for vs in todo.values() for v in vs)
    return max(count, key=lambda v: (count[v], *_newest(v)))


def pick_release_file(files: list[dict]) -> dict | None:
    """The file to unpack: the smallest Python 3 wheel (every wheel holds the same .py
    files, laid out as installed), else the smallest sdist; none over MAX_RELEASE."""

    def python3(name: str) -> bool:
        parts = name[: -len(".whl")].split("-")
        return len(parts) >= 5 and any(
            t.startswith(("py3", "cp3", "pp3")) for t in parts[-3].split(".")
        )

    ok = [
        f
        for f in files
        if isinstance(f, dict)
        and isinstance(f.get("size"), int)
        and f["size"] <= MAX_RELEASE
        and str(f.get("url", "")).startswith(PYPI_FILES)
        and _SHA256.match(str((f.get("digests") or {}).get("sha256", "")))
    ]
    wheels = [f for f in ok if f.get("packagetype") == "bdist_wheel" and python3(f["filename"])]
    sdists = [
        f
        for f in ok
        if f.get("packagetype") == "sdist" and f["filename"].endswith((".tar.gz", ".zip"))
    ]
    for group in (wheels, sdists):
        if group:
            return min(group, key=lambda f: (f["size"], f["filename"]))
    return None


def _members(data: bytes, filename: str):
    """(path, bytes) of the archive's regular .py files, in name order. The archive is
    untrusted: nothing is extracted by its own paths, links are skipped, sizes capped."""
    found = []
    total = 0
    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                link = (info.external_attr >> 16) & 0o170000 == 0o120000
                if info.is_dir() or link or not info.filename.endswith(".py"):
                    continue
                if info.file_size > MAX_MEMBER or total + info.file_size > MAX_UNPACKED:
                    continue
                total += info.file_size
                found.append((info.filename, archive.read(info)))
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive.getmembers():
                if not member.isfile() or not member.name.endswith(".py"):
                    continue
                if member.size > MAX_MEMBER or total + member.size > MAX_UNPACKED:
                    continue
                total += member.size
                body = archive.extractfile(member)
                if body is not None:
                    found.append((member.name, body.read(MAX_MEMBER + 1)))
    return sorted(found, key=lambda m: m[0])


def package_path(member: str, dist: str) -> str | None:
    """Where an archive file goes under the unpacked root: its import path
    (yaml/constructor.py), or None when it is not the distribution's code."""
    module = module_for(member.lstrip("/"), dist)
    if module is None or not all(_IDENT.match(p) for p in module.split(".")):
        return None
    path = module.replace(".", "/")
    return f"{path}/__init__.py" if member.endswith("/__init__.py") else f"{path}.py"


def fetch_release(fetcher: Fetcher, dist: str, version: str) -> Path | None:
    """The distribution's own .py files at `version`, unpacked by import path under
    CACHE/src (cached), or None when no release file could be fetched. Nothing from
    the release is run: no install, no build step."""
    out = CACHE / "src" / f"{dist}-{version}"
    done = out / ".complete"
    if done.exists():
        return out
    base = CACHE / "pypi" / dist
    meta = fetcher.get(PYPI_JSON.format(dist=dist, version=version), base / f"{version}.json")
    try:
        files = json.loads(meta)["urls"] if meta is not None else None
    except (ValueError, KeyError, TypeError):
        files = None
    chosen = pick_release_file(files) if isinstance(files, list) else None
    if chosen is None:
        return None
    sha = chosen["digests"]["sha256"]
    ext = ".tar.gz" if chosen["filename"].endswith(".tar.gz") else chosen["filename"][-4:]
    data = fetcher.get(chosen["url"], base / f"{sha}{ext}", MAX_RELEASE)
    if data is None or hashlib.sha256(data).hexdigest() != sha:
        return None
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    try:
        members = _members(data, chosen["filename"])
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError):
        return None
    for member, body in members:
        target = package_path(member, dist)
        if target is None or len(body) > MAX_MEMBER or (out / target).exists():
            continue  # an sdist's second copy (PyYAML's lib/ and lib3/): the first wins
        (out / target).parent.mkdir(parents=True, exist_ok=True)
        (out / target).write_bytes(body)
    done.write_text(chosen["filename"] + "\n", encoding="utf-8")
    return out


def bare_python() -> Path:
    """An interpreter with nothing installed, so Pyright resolves the package's imports of
    itself to the unpacked copy and not to one installed beside this script."""
    venv = CACHE / "venv"
    python = venv / "bin" / "python"
    if not python.exists():
        venv_module.create(venv, with_pip=False)
    return python


def _module_defs(body: list[ast.stmt]):
    """The function and class definitions a module body makes, also under if/try."""
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield node
        elif isinstance(node, (ast.If, ast.Try, ast.With)):
            inner = [*node.body, *getattr(node, "orelse", []), *getattr(node, "finalbody", [])]
            for handler in getattr(node, "handlers", []):
                inner += handler.body
            yield from _module_defs(inner)


def _exported(tree: ast.Module) -> set[str] | None:
    """The module's `__all__`, or None when it sets none or builds it at run time."""
    names: set[str] = set()
    seen = dynamic = False
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            targets, value = [node.target], node.value
        else:
            continue
        if not any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            continue
        seen = True
        if isinstance(value, (ast.List, ast.Tuple)) and all(
            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts
        ):
            names.update(e.value for e in value.elts)
        else:
            dynamic = True
    return names if seen and not dynamic else None


def definitions(root: Path) -> tuple[dict[str, str], set[str]]:
    """(every function and method -> its root-relative file, the public ones).

    Public: in a module with no leading underscore in its dotted path, a top-level
    function or a method of a top-level class (or of a class nested in one), with no
    leading underscore in any name but `__init__` (the constructor), and when the module
    sets `__all__`, the function or class is listed in it."""
    every: dict[str, str] = {}
    public: set[str] = set()

    def walk(node: ast.AST, prefix: str, rel: str, shown: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}.{child.name}"
                ok = shown and (not child.name.startswith("_") or child.name == "__init__")
                if not isinstance(child, ast.ClassDef):
                    every.setdefault(name, rel)
                    if ok:
                        public.add(name)
                    ok = False  # a function's nested functions cannot be called from outside
                walk(child, name, rel, ok)
            else:
                walk(child, prefix, rel, False)

    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        parts = rel[: -len(".py")].split("/")
        if parts[-1] == "__init__":
            parts.pop()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(path.read_bytes())
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        module = ".".join(parts)
        exported = _exported(tree)
        module_ok = not any(p.startswith("_") for p in parts)
        for node in _module_defs(tree.body):
            shown = module_ok and (exported is None or node.name in exported)
            holder = ast.Module(body=[node], type_ignores=[])
            walk(holder, module, rel, shown)
    return every, public


def entry_points(
    resolver: Resolver, every: dict[str, str], public: set[str], targets: dict[str, bool]
) -> dict[str, tuple[bool, tuple[str, ...]]]:
    """Public function -> (whether the path is good, the path from it down to one of
    `targets`), the shortest within DEPTH calls. `targets` maps a vulnerable function to
    whether its symbol is high confidence; a path is good when that is so and every call
    on it is type-resolved. Of two paths of one length, a good one wins, then the one
    that sorts first. A good path also wins over a shorter one that is not, so a guessed
    edge (a name match, a subclass override) never hides a type-resolved path. Targets
    the release does not define are skipped."""
    frontier = {q: (high, (q,)) for q, high in sorted(targets.items()) if q in every}
    files = {q: every[q] for q in frontier}
    seen = dict(frontier)
    for _ in range(DEPTH):
        if not frontier:
            break
        found: dict[str, tuple[bool, tuple[str, ...]]] = {}
        for e in resolver.calls_to({(files[q], q) for q in frontier}):
            if e.callee not in frontier:
                continue
            good, path = frontier[e.callee]
            new = (good and e.how == "type-resolved", (e.caller, *path))
            if e.caller in seen and (seen[e.caller][0] or not new[0]):
                continue
            old = found.get(e.caller)
            if old is None or (not new[0], new[1]) < (not old[0], old[1]):
                found[e.caller] = new
                files[e.caller] = e.file
        seen.update(found)
        frontier = found
    return {q: v for q, v in sorted(seen.items()) if q in public and len(v[1]) > 1}


def add_entry_points(
    table: dict[str, dict[str, list[dict]]],
    versions: dict[tuple[str, str], set[str]],
    release: Callable[[str, str], Path | None],
    python: Path | None = None,
) -> dict:
    """Add each advisory's public entry points to `table` (in place); return the stats.
    `release(dist, version)` is the unpacked release, or None."""
    stats: Counter = Counter()
    lengths: Counter = Counter()
    for dist in sorted(table):
        advisories = table[dist]
        todo = {a: set(versions.get((dist, a), ())) for a in advisories}
        stats["advisories_without_versions"] += sum(not vs for vs in todo.values())
        todo = {a: vs for a, vs in todo.items() if vs}
        misses = 0
        retried: set[str] = set()
        while todo and misses < MAX_MISSES:
            version = next_release(todo)
            planned = sorted(a for a, vs in todo.items() if version in vs)
            root = release(dist, version)
            if root is None:
                misses += 1
                stats["releases_unfetched"] += 1
                todo = {a: vs - {version} for a, vs in todo.items() if vs - {version}}
                continue
            for advisory in planned:
                del todo[advisory]
            stats["releases_analysed"] += 1
            every, public = definitions(root)
            try:
                resolver = Resolver(root, python)
            except LangserverError:
                stats["releases_unresolved"] += 1
                continue
            try:
                for advisory in planned:
                    entries = advisories[advisory]
                    targets = {e["qualname"]: e["confidence"] == "high" for e in entries}
                    if not any(q in every for q in targets):
                        # Mined from the fixed file, the functions may be newer than this
                        # release: try once more at the newest release it affects.
                        newest = max(versions[(dist, advisory)], key=_newest)
                        if advisory not in retried and newest != version:
                            retried.add(advisory)
                            todo[advisory] = {newest}
                        else:
                            stats["advisories_symbols_absent"] += 1
                        continue
                    stats["advisories_analysed"] += 1
                    found = entry_points(resolver, every, public, targets)
                    added = [
                        {
                            "qualname": q,
                            "source": "callgraph",
                            "confidence": "high" if good else "low",
                            "via": list(path[1:]),
                        }
                        for q, (good, path) in found.items()
                        if q not in targets
                    ]
                    for e in added:
                        stats["entries_" + e["confidence"]] += 1
                        lengths[str(len(e["via"]))] += 1
                    stats["advisories_with_entry_points"] += bool(added)
                    entries.extend(added)
                    entries.sort(key=lambda e: (e["qualname"], e["source"]))
            except LangserverError:
                stats["releases_unresolved"] += 1
            finally:
                resolver.close()
    return {**dict(sorted(stats.items())), "paths_by_length": dict(sorted(lengths.items()))}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--offline", action="store_true", help="use only cached downloads")
    parser.add_argument("--refresh-osv", action="store_true", help="download a new OSV export")
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument(
        "--curated-only",
        action="store_true",
        help="add the curated entries to the pack at --out; mine nothing, keep the rest",
    )
    args = parser.parse_args(argv)
    if args.curated_only and args.refresh_osv:
        parser.error("--curated-only keeps the pack's OSV export; it cannot refresh it")

    records, digest = load_osv(args.refresh_osv, args.offline)
    curated = json.loads(CURATED.read_text(encoding="utf-8"))
    if args.curated_only:
        doc = json.loads(args.out.read_text(encoding="utf-8"))
        doc["header"]["curated"] = add_curated(
            doc["symbols"]["pypi"], doc["aliases"], records, curated
        )
        doc["header"].update(attribution=ATTRIBUTION, curated_method=CURATED_METHOD)
        args.out.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(doc["header"]["curated"], sort_keys=True), file=sys.stderr)
        return 0
    fetcher = Fetcher(args.offline)
    table, aliases, stats = build(records, fetcher)
    warnings.simplefilter("ignore", SyntaxWarning)  # old library code; not ours to report
    stats["callgraph"] = add_entry_points(
        table,
        affected_versions(records),
        lambda dist, version: fetch_release(fetcher, dist, version),
        bare_python(),
    )
    stats["curated"] = add_curated(table, aliases, records, curated)
    header = {
        "format": 2,
        "script_version": SCRIPT_VERSION,
        "osv_export": OSV_ZIP_URL,
        "osv_export_sha256": digest,
        "osv_snapshot": max(str(r.get("modified", "")) for r in records),
        "packages": PACKAGES,
        "package_prefixes": list(PREFIXES),
        "sources": SOURCES,
        "attribution": ATTRIBUTION,
        "confidence": (
            "high: the symbol is listed by OSV, or matches one OSV lists, or the fix "
            "changed 1 to 3 functions and the advisory text names one of them; low: "
            "otherwise. A callgraph entry is high when the symbol it reaches is high "
            "and every call on its path was type-resolved, low otherwise"
        ),
        "callgraph_method": (
            f"source callgraph: a public function or method of the package that reaches "
            f"one of the advisory's other symbols in at most {DEPTH} calls resolved by "
            "rowan2.resolve_py over the .py files of a release the advisory lists as "
            "affected (fetched from PyPI, never installed or run); `via` is the rest of "
            "the path, ending at that symbol. Public: no leading underscore in the module "
            "path or the names (bar __init__), and in __all__ when the module sets one"
        ),
        "curated_method": CURATED_METHOD,
        **stats,
    }
    doc = {"header": header, "aliases": aliases, "symbols": {"pypi": table}}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=1, sort_keys=True), file=sys.stderr)
    print(f"requests {fetcher.requests}, failed {fetcher.failures}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
