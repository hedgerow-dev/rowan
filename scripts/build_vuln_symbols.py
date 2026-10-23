"""Build rowan2/data/vuln_symbols.json: the vulnerable functions of dependency CVEs,
mined from the advisories' fix commits. Run by Hedgerow, not by users; it uses the
network, rowan2.vulndata reads the result offline.

    python scripts/build_vuln_symbols.py [--offline] [--refresh-osv]

Inputs: OSV's bulk PyPI export, limited to PACKAGES below. For each advisory with a
GitHub fix commit, the commit's .patch and the post-fix copy of each changed Python
file are fetched (github.com and raw.githubusercontent.com, not the API), and the
functions and methods whose body changed are the advisory's symbols. Deterministic:
no model decides anything, and every download is cached under .cache/vuln_symbols
(gitignored), so a rerun with --offline gives the same bytes.

Downloaded patches and files are untrusted data. They are only parsed (ast.parse,
never executed) and are cached under hashed names, never under paths they supply.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache" / "vuln_symbols"
OUT = ROOT / "rowan2" / "data" / "vuln_symbols.json"
OSV_ZIP_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
SCRIPT_VERSION = "1"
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
    "function names were derived by Hedgerow from the public fix commits. "
    "Malicious-package (MAL-*) records are not used."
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

    def get(self, url: str, path: Path) -> bytes | None:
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
            # https URLs built from fixed github.com templates
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
            try:
                with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
                    data = response.read(MAX_DOWNLOAD + 1)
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
            if data is None or len(data) > MAX_DOWNLOAD:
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--offline", action="store_true", help="use only cached downloads")
    parser.add_argument("--refresh-osv", action="store_true", help="download a new OSV export")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)

    records, digest = load_osv(args.refresh_osv, args.offline)
    fetcher = Fetcher(args.offline)
    table, aliases, stats = build(records, fetcher)
    header = {
        "format": 1,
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
            "otherwise"
        ),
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
