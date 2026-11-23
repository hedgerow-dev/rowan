"""rowan2.opengrep: timeout process-group kill (#36) and cache-key hashing (#39).

Neither test needs a real Opengrep binary: the timeout test uses a fake
binary that forks a worker and waits, and the hash tests use _source_hash
directly.
"""

import hashlib
import os
import subprocess
import time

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
