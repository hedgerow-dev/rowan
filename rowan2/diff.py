"""PR mode: the lines a change touched since a git ref, so a scan can keep only the
findings whose flow runs through them. Git runs with list-form argv, never a shell."""

import ast
import re
import subprocess
from pathlib import Path

from rowan2 import opengrep, resolve_ts
from rowan2.schema import Finding

# Changed lines per file, relative to the scan root. None means every line (a new file).
Changes = dict[str, set[int] | None]

# The repo's own config cannot swap in a diff program, a text converter or a
# filesystem monitor, and pathspecs are never read as globs or magic.
_GIT = ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "--literal-pathspecs"]
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


class DiffError(Exception):
    """PATH is not in a git repo, BASE is not a commit, or git failed."""


def changed_lines(path: Path, base: str) -> Changes:
    """The lines under PATH changed since BASE: commits since BASE and HEAD's merge
    base, staged and unstaged edits, and untracked files. All are diffed against the
    working tree in one go, so every line number is the one the scan sees."""
    if base.startswith("-"):
        raise DiffError(f"refusing git ref {base!r}: it starts with '-'")
    target = Path(path).resolve()
    root, spec = (target.parent, target.name) if target.is_file() else (target, ".")
    try:
        _git(root, "rev-parse", "--git-dir")
    except DiffError:
        raise DiffError(f"{path} is not in a git repository") from None
    try:
        commit = _git(root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}").strip()
    except DiffError:
        raise DiffError(f"unknown git ref {base!r}") from None
    merge_base = _git(root, "merge-base", commit, "HEAD").strip()

    diff = ["diff", "--find-renames", "--relative", "--no-ext-diff", "--no-textconv"]
    patch = _git(
        root, *diff, "--unified=0", "--src-prefix=a/", "--dst-prefix=b/", merge_base, "--", spec
    )
    changes: Changes = {}
    deletions: dict[str, list[int]] = {}  # file -> new-side lines a pure deletion follows
    file = None
    header = False  # in a file's header, where "+++ " names the file, not an added line
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            file, header = None, True
        elif header and line.startswith("+++ "):
            name = _unquote(line[4:].removesuffix("\t"))
            file = name[2:] if name.startswith("b/") else None  # None: /dev/null, a deletion
            if file is not None:
                changes.setdefault(file, set())
        elif hunk := _HUNK.match(line):
            header = False
            if file is None:
                continue
            start, count = int(hunk[1]), int(hunk[2] or 1)
            if count:
                changes[file].update(range(start, start + count))
            else:
                deletions.setdefault(file, []).append(start)

    added = _git(root, *diff, "--name-only", "--diff-filter=A", "-z", merge_base, "--", spec)
    untracked = _git(root, "ls-files", "--others", "--exclude-standard", "-z", "--", spec)
    for name in (added + untracked).split("\0"):
        if name:
            changes[name] = None

    # A deletion (a sanitizer or guard taken out) changes what the code around it does.
    # Inside a function, that is the whole function; at module level, the lines on
    # either side. The deletion sits between new lines `after` and `after + 1`.
    deletions = {name: points for name, points in deletions.items() if changes[name] is not None}
    spans = _function_spans(root, sorted(deletions))
    for name, points in deletions.items():
        for after in points:
            around = [(s, e) for s, e in spans.get(name, ()) if s <= after and after + 1 <= e]
            if around:
                start, end = min(around, key=lambda span: span[1] - span[0])
                changes[name].update(range(start, end + 1))
            else:
                changes[name].update({max(after, 1), after + 1})
    return {name: lines for name, lines in changes.items() if lines is None or lines}


def touches(finding: Finding, changes: Changes) -> bool:
    """True if any step of the finding's flow is in a new file or on a changed line."""
    for step in finding.flow:
        if step.file in changes:
            lines = changes[step.file]
            if lines is None or step.line in lines:
                return True
    return False


def _function_spans(root: Path, files: list[str]) -> dict[str, list[tuple[int, int]]]:
    """The (first, last) line of each function, nested ones included, in the files that
    parse. A file that does not parse, or is in another language, has none."""
    spans: dict[str, list[tuple[int, int]]] = {}
    js_ts = opengrep.EXTENSIONS["typescript"] + opengrep.EXTENSIONS["javascript"]
    for name in files:
        if name.endswith(".py"):
            try:
                tree = ast.parse((root / name).read_bytes())
            except (OSError, SyntaxError, ValueError):
                continue
            spans[name] = [
                (node.lineno, node.end_lineno or node.lineno)
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            ]
        elif name.endswith(".go"):
            spans[name] = _go_spans(root / name)
    scripts = [name for name in files if name.endswith(js_ts)]
    try:
        facts = resolve_ts.guard_facts(root, scripts)
    except resolve_ts.ResolverError:
        facts = {}
    for name, fact in facts.items():
        if fact:
            spans[name] = [(func["start"], func["end"]) for func in fact["funcs"]]
    return spans


def _go_spans(path: Path) -> list[tuple[int, int]]:
    try:
        import tree_sitter_go
        from tree_sitter import Language, Parser

        source = path.read_bytes()
    except (ImportError, OSError):
        return []
    stack = [Parser(Language(tree_sitter_go.language())).parse(source).root_node]
    spans = []
    while stack:
        node = stack.pop()
        if node.type in ("function_declaration", "method_declaration", "func_literal"):
            spans.append((node.start_point[0] + 1, node.end_point[0] + 1))
        stack.extend(node.children)
    return spans


def _git(cwd: Path, *args: str) -> str:
    try:
        # git from PATH, list-form argv, no shell.
        proc = subprocess.run(  # noqa: S603
            [*_GIT, *args],
            cwd=cwd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DiffError(f"cannot run git: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip().splitlines()
        raise DiffError(f"git {args[0]} failed" + (f": {detail[0]}" if detail else ""))
    return proc.stdout


def _unquote(name: str) -> str:
    """Undo git's C-style quoting of a path with a quote, backslash or control character."""
    if not (name.startswith('"') and name.endswith('"')):
        return name
    out = bytearray()
    text = name[1:-1]
    i = 0
    while i < len(text):
        if text[i] != "\\":
            out += text[i].encode("utf-8")
            i += 1
        elif text[i + 1] in _ESCAPES:
            out.append(_ESCAPES[text[i + 1]])
            i += 2
        else:  # three octal digits
            out.append(int(text[i + 1 : i + 4], 8))
            i += 4
    return out.decode("utf-8", errors="replace")
