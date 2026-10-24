"""Tests for PR mode: `rowan2 scan PATH --diff BASE` (rowan2.diff and the CLI)."""

import json
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from rowan2 import diff, opengrep
from rowan2.cli import main
from rowan2.diff import DiffError, changed_lines

needs_opengrep = pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")

VULNERABLE = """\
import os

from flask import request


def run():
    os.system("ls " + request.args.get("dir"))
"""

# Line 7 is the source, line 9 the sink.
PING = """\
import os

from flask import request


def ping():
    host = {host}
    print("pinging")
    os.system("ping -c 1 " + host)
"""
SAFE_PING = PING.format(host='"localhost"')
TAINTED_PING = PING.format(host='request.args.get("host")')


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path):
    """A repo whose main branch has one pre-existing finding (old.py) and a safe
    ping.py, checked out on a new branch `feature`."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / "old.py").write_text(VULNERABLE, encoding="utf-8")
    (root / "ping.py").write_text(SAFE_PING, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    _git(root, "checkout", "-q", "-b", "feature")
    return root


def _commit(repo: Path, message: str = "change") -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def _run(*args: str):
    return CliRunner().invoke(main, list(args))


def _finding_files(repo: Path, *extra: str) -> set[str]:
    result = _run("scan", str(repo), "-f", "json", "--diff", "main", *extra)
    assert result.exit_code == 0, result.stderr
    return {f["sink"]["file"] for f in _findings(result.stdout)}


def _findings(stdout: str) -> list[dict]:
    findings = json.loads(stdout)["findings"]
    return [{**f, "sink": f["flow"][-1]} for f in findings]


@needs_opengrep
def test_only_the_new_flow_is_reported(repo):
    (repo / "new.py").write_text(VULNERABLE, encoding="utf-8")
    _commit(repo)
    assert _finding_files(repo) == {"new.py"}


@needs_opengrep
def test_unchanged_pre_existing_finding_is_filtered_out(repo):
    (repo / "README").write_text("docs only\n", encoding="utf-8")
    _commit(repo)
    full = _run("scan", str(repo), "-f", "json")
    assert {f["sink"]["file"] for f in _findings(full.stdout)} == {"old.py"}
    assert _finding_files(repo) == set()


@needs_opengrep
@pytest.mark.parametrize("committed", [True, False])
def test_flow_whose_source_changed_but_sink_did_not_is_reported(repo, committed):
    (repo / "ping.py").write_text(TAINTED_PING, encoding="utf-8")
    if committed:
        _commit(repo)
    result = _run("scan", str(repo), "-f", "json", "--diff", "main")
    assert result.exit_code == 0, result.stderr
    [finding] = _findings(result.stdout)
    steps = {(s["kind"], s["line"]) for s in finding["flow"]}
    assert ("source", 7) in steps
    assert ("sink", 9) in steps


@needs_opengrep
def test_untracked_new_file_counts(repo):
    (repo / "new.py").write_text(VULNERABLE, encoding="utf-8")
    assert _finding_files(repo) == {"new.py"}


@needs_opengrep
def test_pure_rename_is_not_a_new_file(repo):
    _git(repo, "mv", "old.py", "moved.py")
    _commit(repo)
    assert _finding_files(repo) == set()


@needs_opengrep
def test_fail_on_applies_to_the_filtered_findings(repo):
    assert _run("scan", str(repo), "--fail-on", "high").exit_code == 1
    assert _run("scan", str(repo), "--diff", "main", "--fail-on", "high").exit_code == 0
    (repo / "new.py").write_text(VULNERABLE, encoding="utf-8")
    assert _run("scan", str(repo), "--diff", "main", "--fail-on", "high").exit_code == 1


@needs_opengrep
def test_output_is_byte_identical_and_text_says_what_was_filtered(repo):
    (repo / "new.py").write_text(VULNERABLE, encoding="utf-8")
    first = _run("scan", str(repo), "-f", "json", "--diff", "main")
    second = _run("scan", str(repo), "-f", "json", "--diff", "main")
    assert first.exit_code == 0, first.stderr
    assert first.stdout_bytes == second.stdout_bytes
    text = _run("scan", str(repo), "--diff", "main").stdout
    assert "coverage is for the whole repo; findings filtered to 1 changed files" in text


def test_unknown_base_exits_2(repo):
    result = _run("scan", str(repo), "--diff", "no-such-branch")
    assert result.exit_code == 2
    assert "no-such-branch" in result.stderr
    assert len(result.stderr.strip().splitlines()) == 1


def test_base_starting_with_dash_is_refused(repo):
    result = _run("scan", str(repo), "--diff=--output=/tmp/x")
    assert result.exit_code == 2
    assert "starts with '-'" in result.stderr


def test_not_a_git_repo_exits_2(tmp_path):
    (tmp_path / "app.py").write_text(VULNERABLE, encoding="utf-8")
    result = _run("scan", str(tmp_path), "--diff", "main")
    assert result.exit_code == 2
    assert "not in a git repository" in result.stderr


def test_changed_lines_handles_odd_names_renames_and_subdirectories(repo):
    sub = repo / "pkg"
    sub.mkdir()
    for name in ("sp ace.py", 'q"uote.py', "üni.py"):
        (sub / name).write_text("a\nb\nc\n", encoding="utf-8")
    (repo / "outside.py").write_text("x\n", encoding="utf-8")
    _commit(repo, "files")
    _git(repo, "branch", "-f", "main")  # these are now the base
    (sub / "sp ace.py").write_text("a\nB\nc\n", encoding="utf-8")
    (sub / 'q"uote.py').write_text("a\nb\nc\nd\n", encoding="utf-8")
    _git(repo, "mv", "pkg/üni.py", "pkg/renamed.py")
    (repo / "outside.py").write_text("y\n", encoding="utf-8")
    (sub / "untracked.py").write_text("u\n", encoding="utf-8")

    assert changed_lines(sub, "main") == {
        "sp ace.py": {2},
        'q"uote.py': {4},
        "untracked.py": None,
    }
    assert changed_lines(sub / "sp ace.py", "main") == {"sp ace.py": {2}}


def test_changed_lines_refuses_option_like_refs(repo):
    with pytest.raises(DiffError):
        changed_lines(repo, "-p")


QUOTED_PING = """\
import os
import shlex

from flask import request


def ping():
    host = request.args.get("host")
    host = shlex.quote(host)
    os.system("ping -c 1 " + host)
"""


@needs_opengrep
def test_deleting_only_a_sanitizer_line_reports_the_flow_it_unprotects(repo):
    (repo / "ping.py").write_text(QUOTED_PING, encoding="utf-8")
    _commit(repo, "quote")
    _git(repo, "branch", "-f", "main")
    assert _finding_files(repo) == set()
    assert _run("scan", str(repo), "-f", "json").exit_code == 0
    unquoted = QUOTED_PING.replace("    host = shlex.quote(host)\n", "")
    (repo / "ping.py").write_text(unquoted, encoding="utf-8")
    _commit(repo, "drop quote")
    assert _finding_files(repo) == {"ping.py"}


# Line 4 of each is deleted; afterwards the function holding it starts on line 3.
DELETE_IN_FUNCTION = {
    "a.py": ("x = 1\n\ndef f(a):\n    a = 1\n    a = 2\n    return a\n\ny = 2\n", (3, 5)),
    "a.go": ("package a\n\nfunc F(a int) int {\n\ta = 1\n\ta = 2\n\treturn a\n}\n", (3, 6)),
    "a.ts": ("const x = 1;\n\nconst f = (a) => {\n  a = 1;\n  a = 2;\n  return a;\n};\n", (3, 6)),
}


@pytest.mark.parametrize("name", sorted(DELETE_IN_FUNCTION))
def test_deletion_inside_a_function_marks_the_whole_function(repo, name):
    source, (start, end) = DELETE_IN_FUNCTION[name]
    (repo / name).write_text(source, encoding="utf-8")
    _commit(repo, "add")
    _git(repo, "branch", "-f", "main")
    lines = source.splitlines(keepends=True)
    (repo / name).write_text("".join(lines[:3] + lines[4:]), encoding="utf-8")
    assert changed_lines(repo, "main") == {name: set(range(start, end + 1))}


def test_deletion_at_module_level_marks_the_lines_around_it(repo):
    (repo / "m.py").write_text("a = 1\nb = 2\nc = 3\nd = 4\n", encoding="utf-8")
    _commit(repo, "add")
    _git(repo, "branch", "-f", "main")
    (repo / "m.py").write_text("a = 1\nb = 2\nd = 4\n", encoding="utf-8")
    assert changed_lines(repo, "main") == {"m.py": {2, 3}}


@pytest.mark.parametrize("committed", [True, False])
def test_diff_attribute_cannot_hide_a_change(repo, committed):
    # `-diff` makes git print "Binary files differ" with no hunks.
    (repo / ".gitattributes").write_text("*.py -diff\n", encoding="utf-8")
    (repo / "ping.py").write_text(TAINTED_PING, encoding="utf-8")
    if committed:
        _commit(repo)
    assert changed_lines(repo, "main") == {".gitattributes": None, "ping.py": {7}}


# Protocol 0 pickle of os.system("echo pwned"): text, so it would diff line by line,
# but the model scanner reports its findings on line 1.
PICKLE = b"cos\nsystem\n(S'echo {}'\ntR.\n"


def test_changed_model_file_counts_as_fully_changed(repo):
    (repo / "model.pkl").write_bytes(PICKLE.replace(b"{}", b"hi"))
    _commit(repo, "model")
    _git(repo, "branch", "-f", "main")
    (repo / "model.pkl").write_bytes(PICKLE.replace(b"{}", b"pwned"))
    assert changed_lines(repo, "main") == {"model.pkl": None}


def test_line_ending_only_change_marks_every_line_findings_use(repo):
    # Findings count lines by \n, so a file of lone \r endings is one changed line.
    (repo / "ping.py").write_bytes(SAFE_PING.replace("\n", "\r").encode())
    assert changed_lines(repo, "main") == {"ping.py": {1}}


def test_crlf_working_copy_of_an_lf_file_is_unchanged(repo):
    # What core.autocrlf checks out on Windows.
    (repo / "ping.py").write_bytes(SAFE_PING.replace("\n", "\r\n").encode())
    assert changed_lines(repo, "main") == {}


def test_file_replaced_by_a_symlink_is_not_followed(repo):
    (repo / "ping.py").unlink()
    (repo / "ping.py").symlink_to("/dev/zero")
    assert changed_lines(repo, "main") == {"ping.py": None}


def test_repo_configured_programs_never_run(repo, tmp_path):
    """A filter or fsmonitor hook in an untrusted .git/config must not run."""
    marker = tmp_path / "RAN"
    hook = f"sh -c 'touch {marker}; cat'"
    (repo / ".gitattributes").write_text("*.py filter=evil diff=evil\n", encoding="utf-8")
    (repo / "new.py").write_text("x = 1\n", encoding="utf-8")
    _commit(repo, "attributes")
    for key, value in [
        ("filter.evil.clean", hook),
        ("filter.evil.smudge", hook),
        ("filter.evil.process", hook),
        ("diff.evil.textconv", hook),
        ("diff.evil.command", hook),
        ("core.fsmonitor", f"sh -c 'touch {marker}'"),
    ]:
        _git(repo, "config", key, value)
    (repo / "ping.py").write_text(TAINTED_PING, encoding="utf-8")
    old = repo / "old.py"
    old.touch()  # stat no longer matches the index, so git would re-read it

    changes = changed_lines(repo, "main")
    assert not marker.exists()
    assert changes == {".gitattributes": None, "ping.py": {7}, "new.py": None}


def test_lone_cr_in_a_comment_cannot_shift_the_changed_lines(repo):
    # Findings number lines by \n only; a lone \r must not be a line break here either.
    (repo / "app.py").write_text('import os\n# note\n\ndef view():\n    return "ok"\n')
    _commit(repo, "add")
    _git(repo, "branch", "-f", "main")
    (repo / "app.py").write_bytes(
        b'import os\n# note\r# more\n\ndef view():\n    os.system(x)\n    return "ok"\n'
    )
    assert changed_lines(repo, "main") == {"app.py": {2, 5}}


def test_deletion_in_a_file_too_deep_to_parse_marks_every_line(repo):
    deep = "x = " + "+".join(["a"] * 120_000) + "\n"  # ast.parse: RecursionError
    (repo / "deep.py").write_text("def f():\n    a = 1\n    b = 2\n    return a\n" + deep)
    _commit(repo, "add")
    _git(repo, "branch", "-f", "main")
    (repo / "deep.py").write_text("def f():\n    a = 1\n    return a\n" + deep)
    assert changed_lines(repo, "main") == {"deep.py": None}


def test_a_file_over_the_size_cap_is_not_read_whole(repo, monkeypatch):
    # No layer analyzes a source file over the cap, so it is never line-diffed: changed,
    # it counts as every line; unchanged, it is left out. Either way it is hashed in
    # chunks, never held whole.
    big = "x = 1\n" * 200_000
    (repo / "big.py").write_text(big)
    (repo / "same.py").write_text(big)
    _commit(repo)
    _git(repo, "checkout", "-q", "-b", "next")
    (repo / "big.py").write_text("x = 2\n" * 200_000)
    real = Path.read_bytes

    def read_bytes(self):
        assert self.stat().st_size <= opengrep.MAX_TARGET_BYTES, f"read {self.name} whole"
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    changes = changed_lines(repo, "feature")
    assert changes == {"big.py": None}


def test_an_old_version_over_the_size_cap_is_not_read(repo, monkeypatch):
    # The current file is small, but its version at the base is over the cap: that
    # blob is never fetched whole, and the file counts as every line changed.
    (repo / "was_big.py").write_text("x = 1\n" * 200_000)
    _commit(repo)
    _git(repo, "checkout", "-q", "-b", "next")
    (repo / "was_big.py").write_text("x = 1\n")
    real = diff._git

    def git(cwd, *args):
        if args[:2] == ("cat-file", "blob"):
            size = int(real(cwd, "cat-file", "-s", args[2]))
            assert size <= opengrep.MAX_TARGET_BYTES, "read an oversized blob"
        return real(cwd, *args)

    monkeypatch.setattr(diff, "_git", git)
    assert changed_lines(repo, "feature") == {"was_big.py": None}
