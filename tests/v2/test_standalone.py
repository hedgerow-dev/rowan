"""rowan2 ships without v1: no module under rowan2/ imports the `rowan` package (#28).
Read with ast, so nothing is imported to check it."""

from __future__ import annotations

import ast
from pathlib import Path

import rowan2

PACKAGE = Path(rowan2.__file__).parent


def _v1_imports(path: Path, root: Path = PACKAGE) -> list[str]:
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        else:
            continue
        found += [
            f"{path.relative_to(root)}:{node.lineno} {name}"
            for name in names
            if name == "rowan" or name.startswith("rowan.")
        ]
    return found


def test_rowan2_never_imports_v1():
    modules = sorted(PACKAGE.rglob("*.py"))
    assert len(modules) > 20  # the walk found the package
    assert [hit for path in modules for hit in _v1_imports(path)] == []


def test_the_check_sees_a_v1_import(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("import rowan\nfrom rowan.passes import sca\nfrom rowan2 import deps\n")
    assert _v1_imports(bad, tmp_path) == ["bad.py:1 rowan", "bad.py:2 rowan.passes"]
