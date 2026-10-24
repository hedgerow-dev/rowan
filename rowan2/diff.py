"""PR mode: the lines a change touched since a git ref, so a scan can keep only the
findings whose flow runs through them. Git runs with list-form argv, never a shell.

The scanned repo's own .git/config can name programs (clean and smudge filters,
textconv, an fsmonitor hook) that git runs when it reads working-tree files. So git
is asked only about commits, the index and stored blobs, never the working tree:
this module reads working files from disk and diffs them in Python."""

import ast
import difflib
import hashlib
import os
import stat
import subprocess
from pathlib import Path

from rowan.artifacts import is_model_artifact
from rowan2 import opengrep, resolve_ts
from rowan2.schema import Finding

# Changed lines per file, relative to the scan root. None means every line (a new file).
Changes = dict[str, set[int] | None]

# The repo's own config cannot start a filesystem monitor, and pathspecs are never
# read as globs or magic. A missing blob in a partial clone is an error, not a fetch
# that would run the repo's configured ssh command.
_GIT = ["git", "-c", "core.fsmonitor=false", "--literal-pathspecs"]
_ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}


class DiffError(Exception):
    """PATH is not in a git repo, BASE is not a commit, or git failed."""


def changed_lines(path: Path, base: str) -> Changes:
    """The lines under PATH changed since BASE: commits since BASE and HEAD's merge
    base, staged and unstaged edits, and untracked files. Each working file is
    compared with its merge-base version, so every line number is the one the scan
    sees. A changed model file, a file replaced by a symlink, or a file with a
    deletion that does not parse counts as every line."""
    if base.startswith("-"):
        raise DiffError(f"refusing git ref {base!r}: it starts with '-'")
    target = Path(path).resolve()
    root, spec = (target.parent, target.name) if target.is_file() else (target, ".")
    try:
        _git(root, "rev-parse", "--git-dir")
    except DiffError:
        raise DiffError(f"{path} is not in a git repository") from None
    try:
        commit = _text(root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}").strip()
    except DiffError:
        raise DiffError(f"unknown git ref {base!r}") from None
    merge_base = _text(root, "merge-base", commit, "HEAD").strip()
    algorithm = _text(root, "rev-parse", "--show-object-format").strip()  # sha1 or sha256

    # The index against the merge base: committed and staged changes, with renames.
    # Each current path maps to its blob at the merge base, or None for a new file.
    raw = _text(
        root,
        *("diff", "--cached", "--raw", "-z", "--no-abbrev", "--find-renames", "--relative"),
        *("--no-ext-diff", "--no-textconv", merge_base, "--", spec),
    ).split("\0")
    old: dict[str, str | None] = {}
    i = 0
    while i + 1 < len(raw):
        _, _, old_blob, _, status = raw[i].split()  # ":mode mode blob blob status"
        if status[0] in "RC":  # renamed or copied: old path, then new path
            name, i = raw[i + 2], i + 3
        else:
            name, i = raw[i + 1], i + 2
        if status[0] != "D":
            old[name] = old_blob if status[0] in "MTRC" else None

    changes: Changes = {}
    deletions: dict[str, list[int]] = {}  # file -> new-side lines a pure deletion follows
    for entry in _text(root, "ls-files", "--stage", "-z", "--", spec).split("\0"):
        if not entry:
            continue
        info, name = entry.split("\t", 1)
        mode, blob, _ = info.split()
        if mode not in ("100644", "100755"):  # a symlink or a submodule
            continue
        blob = old.get(name, blob)
        if blob is None:
            changes[name] = None
            continue
        try:
            st = os.lstat(root / name)
            regular = stat.S_ISREG(st.st_mode)
            if regular and st.st_size > opengrep.MAX_TARGET_BYTES:
                # Over the size cap no layer line-diffs it, and it may be gigabytes:
                # hashed in chunks, and if changed it counts as every line.
                if blob != _file_blob_id(algorithm, root / name, st.st_size):
                    changes[name] = None
                continue
            new = (root / name).read_bytes() if regular else b""
        except OSError:  # deleted in the working tree
            continue
        # core.autocrlf stores LF for a working file with CRLF line endings.
        if regular and blob in (
            _blob_id(algorithm, new),
            _blob_id(algorithm, new.replace(b"\r\n", b"\n")),
        ):
            continue
        if not regular or is_model_artifact(Path(name)):  # now a symlink, or a model
            changes[name] = None
            continue
        if int(_text(root, "cat-file", "-s", blob)) > opengrep.MAX_TARGET_BYTES:
            changes[name] = None  # its old version is over the size cap: not read
            continue
        lines, deleted = _hunks(_git(root, "cat-file", "blob", blob), new)
        changes[name] = lines
        if deleted:
            deletions[name] = deleted

    untracked = _text(root, "ls-files", "--others", "--exclude-standard", "-z", "--", spec)
    for name in untracked.split("\0"):
        if name:
            changes[name] = None

    # A deletion (a sanitizer or guard taken out) changes what the code around it does.
    # Inside a function, that is the whole function; at module level, the lines on
    # either side. The deletion sits between new lines `after` and `after + 1`.
    spans = _function_spans(root, sorted(deletions))
    for name, points in deletions.items():
        if name in spans and spans[name] is None:  # cannot tell which function
            changes[name] = None
            continue
        lines = changes[name]  # a set: only line-diffed files have deletions
        for after in points:
            around = [(s, e) for s, e in spans.get(name) or () if s <= after and after + 1 <= e]
            if around:
                start, end = min(around, key=lambda span: span[1] - span[0])
                lines.update(range(start, end + 1))
            else:
                lines.update({max(after, 1), after + 1})
    return changes


def _hunks(old: bytes, new: bytes) -> tuple[set[int], list[int]]:
    """The new-side lines added or replaced, and for each pure deletion the new-side
    line it follows (0 at the top of the file). Lines end at \n only, as findings
    count them: bytes.splitlines also breaks at a lone \r, so one \r added in a
    comment would shift every later line off the finding it belongs to."""
    matcher = difflib.SequenceMatcher(None, old.split(b"\n"), new.split(b"\n"))
    lines: set[int] = set()
    deleted = []
    for op, _, _, start, end in matcher.get_opcodes():
        if op == "delete":
            deleted.append(start)
        elif op != "equal":
            lines.update(range(start + 1, end + 1))
    return lines, deleted


def _blob_id(algorithm: str, data: bytes) -> str:
    """The id git gives a blob with this content, so an unchanged file is skipped
    without reading its old version."""
    digest = hashlib.new(algorithm, b"blob %d\0" % len(data))
    digest.update(data)
    return digest.hexdigest()


def _file_blob_id(algorithm: str, path: Path, size: int) -> str:
    """_blob_id of a file's content, read in chunks. A file that grew since `size` was
    taken gets an id no blob has, so it counts as changed."""
    digest = hashlib.new(algorithm, b"blob %d\0" % size)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def touches(finding: Finding, changes: Changes) -> bool:
    """True if any step of the finding's flow is in a new file or on a changed line."""
    for step in finding.flow:
        if step.file in changes:
            lines = changes[step.file]
            if lines is None or step.line in lines:
                return True
    return False


def _function_spans(root: Path, files: list[str]) -> dict[str, list[tuple[int, int]] | None]:
    """The (first, last) line of each function, nested ones included. A Python file
    that does not parse (bad syntax, or nested too deep) maps to None; a file in
    another language that cannot be read has none."""
    spans: dict[str, list[tuple[int, int]] | None] = {}
    js_ts = opengrep.EXTENSIONS["typescript"] + opengrep.EXTENSIONS["javascript"]
    for name in files:
        if name.endswith(".py"):
            try:
                tree = opengrep.parse_python((root / name).read_bytes())
            except OSError:
                tree = None
            if tree is None:
                spans[name] = None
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


def _git(cwd: Path, *args: str) -> bytes:
    try:
        # git from PATH, list-form argv, no shell.
        proc = subprocess.run(  # noqa: S603
            [*_GIT, *args], cwd=cwd, env=_ENV, capture_output=True, timeout=300
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DiffError(f"cannot run git: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise DiffError(f"git {args[0]} failed" + (f": {detail[0]}" if detail else ""))
    return proc.stdout


def _text(cwd: Path, *args: str) -> str:
    return os.fsdecode(_git(cwd, *args))
