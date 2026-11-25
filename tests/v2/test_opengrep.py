"""rowan2.opengrep: timeout process-group kill (#36) and cache-key hashing (#39).

Neither test needs a real Opengrep binary: the timeout test uses a fake
binary that forks a worker and waits, and the hash tests use _source_hash
directly.
"""

import hashlib
import os
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from rowan2 import __version__, opengrep


def test_source_hash_matches_the_old_layout(tmp_path):
    a = tmp_path / "a.py"
    b = tmp_path / "b.py"
    a.write_bytes(b"x = 1\n")
    b.write_bytes(b"y = 2\n")
    assert opengrep._source_hash(a, b) == hashlib.sha256(b"x = 1\n\0y = 2\n").hexdigest()


def test_source_hash_falls_back_to_version_when_source_is_missing(tmp_path):
    assert (
        opengrep._source_hash(tmp_path / "missing.py")
        == hashlib.sha256(__version__.encode()).hexdigest()
    )


@pytest.mark.skipif(os.name == "nt", reason="process groups are POSIX-only")
def test_run_timeout_kills_the_whole_process_group(tmp_path):
    pidfile = tmp_path / "worker.pid"
    fake = tmp_path / "fake-opengrep"
    fake.write_text(f"#!/bin/sh\nsleep 30 & echo $! > {pidfile}\nwait\n", encoding="utf-8")
    fake.chmod(0o755)
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text("rules: []", encoding="utf-8")
    with pytest.raises(subprocess.TimeoutExpired):
        opengrep._run(str(fake), rules_file, tmp_path, ["a.py"], timeout=1, jobs=1)
    worker = int(pidfile.read_text(encoding="utf-8").strip())
    for _ in range(20):
        try:
            os.kill(worker, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail("forked worker survived the timeout")


def test_batches_hold_at_most_max_files():
    # One run over a whole repo lost every file when it hit the time limit.
    files = [f"m{i}.py" for i in range(7)]
    batches = opengrep._batches(files, 3)
    assert [len(b) for b in batches] == [3, 3, 1]
    assert [f for b in batches for f in b] == files
    assert opengrep._batches(files) == [files]  # cross-file runs: no file cap


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_a_timed_out_batch_loses_only_its_own_files(tmp_path, monkeypatch):
    from rowan2.rules import load_rules

    for i in range(7):
        (tmp_path / f"m{i}.py").write_text(f"x{i} = {i}\n", encoding="utf-8")
    monkeypatch.setattr(opengrep, "MAX_BATCH_FILES", 3)
    real_run, calls = opengrep._run, []

    def second_times_out(binary, rules_file, root, files, timeout, jobs):
        calls.append(files)
        if len(calls) == 2:
            raise subprocess.TimeoutExpired(binary, timeout)
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "_run", second_times_out)
    cov = opengrep.scan(tmp_path, load_rules()).coverage["python"]
    assert (cov.files_parsed, cov.files_failed, cov.bounds_hit) == (4, 3, 3)


def _fake_opengrep(tmp_path, stdout: str, code: int) -> str:
    out = tmp_path / "out.txt"
    out.write_text(stdout, encoding="utf-8")
    binary = tmp_path / "opengrep"
    binary.write_text(f"#!/bin/sh\ncat '{out}'\nexit {code}\n", encoding="utf-8")
    binary.chmod(0o755)
    return str(binary)


@pytest.mark.skipif(os.name == "nt", reason="the fake binary is a shell script")
@pytest.mark.parametrize(
    ("stdout", "code"),
    [
        ("", 0),  # exit 0 with no output: the run was cut short
        ('{"results": [', 0),  # truncated JSON
        ("[]", 0),  # JSON, but not a result object
        ("{}", 9),  # an exit code that is never a result
    ],
)
def test_a_run_without_a_usable_result_is_a_failed_run(tmp_path, stdout, code):
    binary = _fake_opengrep(tmp_path, stdout, code)
    with pytest.raises(opengrep.OpengrepRunError):
        opengrep._run(binary, tmp_path / "rules.yaml", tmp_path, ["a.py"], 60, 1)


@pytest.mark.skipif(os.name == "nt", reason="the fake binary is a shell script")
def test_rejected_rules_are_not_a_failed_run(tmp_path):
    # A bad rule is our bug, not a lost run: it must still stop the scan.
    binary = _fake_opengrep(tmp_path, '{"results": [], "errors": [{"message": "bad rule"}]}', 2)
    with pytest.raises(opengrep.OpengrepError) as err:
        opengrep._run(binary, tmp_path / "rules.yaml", tmp_path, ["a.py"], 60, 1)
    assert not isinstance(err.value, opengrep.OpengrepRunError)


@pytest.mark.skipif(os.name == "nt", reason="the fake binary is a shell script")
@pytest.mark.parametrize("hangs", [False, True])
def test_a_run_leaves_no_temp_files_behind(tmp_path, monkeypatch, hangs):
    # Opengrep writes semgrep-* folders to TMPDIR and removes them only on a clean
    # exit. Killed at the time limit, it left them, and on a host with a small RAM
    # /tmp thousands of them filled it ("Disk quota exceeded").
    system_tmp = tmp_path / "system-tmp"
    system_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(system_tmp))
    monkeypatch.setattr(tempfile, "tempdir", str(system_tmp))  # gettempdir() caches
    seen = tmp_path / "seen.txt"
    binary = tmp_path / "opengrep"
    binary.write_text(
        "#!/bin/sh\n"
        f"echo \"$TMPDIR\" > '{seen}'\n"
        'mkdir -p "$TMPDIR/semgrep-left" && touch "$TMPDIR/semgrep-left/f"\n'
        + ("sleep 30\n" if hangs else "")
        + "echo '{\"results\": []}'\n",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    if hangs:
        with pytest.raises(subprocess.TimeoutExpired):
            opengrep._run(str(binary), tmp_path / "rules.yaml", tmp_path, ["a.py"], 1, 1)
    else:
        opengrep._run(str(binary), tmp_path / "rules.yaml", tmp_path, ["a.py"], 60, 1)
    used = Path(seen.read_text(encoding="utf-8").strip())
    assert used.parent == system_tmp  # a private folder inside the usual temp dir
    assert not used.exists()
    assert list(system_tmp.iterdir()) == []
