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

from rowan2 import __version__, install_opengrep, opengrep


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


def test_set_file_timeout_and_crossfile_search_jobs(tmp_path, monkeypatch):
    import json

    from rowan2 import crossfile
    from rowan2.rules import load_rules

    captured_args = []
    fake = tmp_path / "fake-opengrep"
    capture = tmp_path / "args.json"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        f"open({str(capture)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        "print(json.dumps({'results': [], 'errors': [], 'paths': {'scanned': [], 'skipped': []}}))\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text("rules: []", encoding="utf-8")

    try:
        opengrep.set_file_timeout(15)
        opengrep._run(str(fake), rules_file, tmp_path, ["a.py"], timeout=5, jobs=2)
        argv = json.loads(capture.read_text(encoding="utf-8"))
        assert argv[argv.index("--timeout") + 1] == "15"
        assert argv[argv.index("--timeout-threshold") + 1] == "3"
        assert argv[argv.index("-j") + 1] == "2"

        (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
        seen_jobs = []
        monkeypatch.setattr(opengrep, "find_opengrep", lambda: str(fake))
        monkeypatch.setattr(crossfile, "PARALLEL_RUNS", 3)
        real_run = opengrep._run

        def spy_run(binary, rf, root, files, timeout, jobs):
            seen_jobs.append(jobs)
            captured_args.append(files)
            return real_run(binary, rf, root, files, timeout, jobs)

        monkeypatch.setattr(opengrep, "_run", spy_run)
        walk = crossfile._Walk(tmp_path, load_rules(), [], set(), 10)
        walk.search()
        assert seen_jobs == [3]
    finally:
        opengrep.set_file_timeout(0)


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


def _fake_version_binary(path: Path, body: str, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(mode)
    return path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2.1.0", (2, "2.1.0")),
        ("2.1.0\n", (2, "2.1.0")),
        ("v2.1.0", (2, "2.1.0")),
        ("2.1.0-rc.1+abc", (2, "2.1.0-rc.1+abc")),
        ("opengrep 2.1.0", (2, "2.1.0")),
        ("1.31.0", (1, "1.31.0")),
        ("3.0.0", (3, "3.0.0")),
        ("", None),
        ("not a version", None),
        ("2.1.0\nextra line", None),
    ],
)
def test_parse_version(raw, expected):
    assert install_opengrep._parse_version(raw) == expected


@pytest.mark.skipif(os.name == "nt", reason="fake binaries are shell scripts")
def test_find_opengrep_skips_1x_in_home_and_uses_2x(tmp_path, monkeypatch):
    from rowan2.install_opengrep import PINNED_VERSION, default_prefix

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("PATH", "")

    _fake_version_binary(tmp_path / ".opengrep" / "cli" / "latest" / "opengrep", "echo 1.31.0")
    _fake_version_binary(tmp_path / ".local" / "bin" / "opengrep", "echo 1.31.0")
    pinned = _fake_version_binary(default_prefix(PINNED_VERSION) / "bin" / "opengrep", "echo 2.1.0")

    assert opengrep.find_opengrep() == str(pinned)
    assert opengrep._version(str(pinned)) == "2.1.0"


@pytest.mark.skipif(os.name == "nt", reason="fake binaries are shell scripts")
def test_find_opengrep_lookup_priority_order(tmp_path, monkeypatch):
    from rowan2.install_opengrep import PINNED_VERSION, default_prefix

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    path_old = tmp_path / "path_old"
    path_new = tmp_path / "path_new"
    monkeypatch.setenv("PATH", f"{path_old}{os.pathsep}{path_new}")

    on_path_old = _fake_version_binary(path_old / "opengrep", "echo 1.31.0")
    on_path_new = _fake_version_binary(path_new / "opengrep", "echo 2.1.0")
    og_cli = _fake_version_binary(
        tmp_path / ".opengrep" / "cli" / "latest" / "opengrep", "echo 2.0.0"
    )
    local_bin = _fake_version_binary(tmp_path / ".local" / "bin" / "opengrep", "echo 2.0.1")
    other_managed = _fake_version_binary(
        default_prefix("v2.99.0") / "bin" / "opengrep", "echo 2.99.0"
    )
    older_managed = _fake_version_binary(
        default_prefix("v2.0.5") / "bin" / "opengrep", "echo 2.0.5"
    )
    pinned = _fake_version_binary(default_prefix(PINNED_VERSION) / "bin" / "opengrep", "echo 2.1.0")

    # 1. Pinned Rowan private install comes first.
    assert opengrep.find_opengrep() == str(pinned)

    # 2. Other Rowan-managed installs come next, newest version first.
    pinned.unlink()
    assert opengrep.find_opengrep() == str(other_managed)

    other_managed.unlink()
    assert opengrep.find_opengrep() == str(older_managed)

    # 3. ~/.local/bin/opengrep comes before ~/.opengrep/cli/latest/opengrep.
    older_managed.unlink()
    assert opengrep.find_opengrep() == str(local_bin)

    # 4. ~/.opengrep/cli/latest/opengrep comes before PATH.
    local_bin.unlink()
    assert opengrep.find_opengrep() == str(og_cli)

    # 5. PATH skips an earlier 1.31.0 entry and finds a later 2.1.0 entry.
    og_cli.unlink()
    assert on_path_old.is_file()
    assert opengrep.find_opengrep() == str(on_path_new)


@pytest.mark.skipif(os.name == "nt", reason="fake binaries are shell scripts")
def test_find_opengrep_skips_unusable_and_non_2x_candidates(tmp_path, monkeypatch):
    from rowan2.install_opengrep import PINNED_VERSION, default_prefix

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    path_dir = tmp_path / "path_bin"
    monkeypatch.setenv("PATH", str(path_dir))

    _fake_version_binary(default_prefix(PINNED_VERSION) / "bin" / "opengrep", "echo 3.0.0")
    _fake_version_binary(default_prefix("v2.0.0") / "bin" / "opengrep", "echo 2.0.0", mode=0o644)
    _fake_version_binary(tmp_path / ".local" / "bin" / "opengrep", "exit 1")
    _fake_version_binary(tmp_path / ".opengrep" / "cli" / "latest" / "opengrep", "echo nonsense")
    good = _fake_version_binary(path_dir / "opengrep", "echo 2.1.0")

    assert opengrep.find_opengrep() == str(good)


@pytest.mark.skipif(os.name == "nt", reason="fake binaries are shell scripts")
def test_no_compatible_opengrep_raises_clear_error_with_found_versions(tmp_path, monkeypatch):
    from rowan2 import crossfile
    from rowan2.rules import load_rules

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / ".local" / "bin"))

    og_cli = _fake_version_binary(
        tmp_path / ".opengrep" / "cli" / "latest" / "opengrep", "echo 1.31.0"
    )
    local_bin = tmp_path / ".local" / "bin" / "opengrep"
    local_bin.parent.mkdir(parents=True, exist_ok=True)
    local_bin.symlink_to(og_cli)  # same realpath: should only be reported once

    assert opengrep.find_opengrep() is None
    with pytest.raises(opengrep.OpengrepError) as err:
        opengrep.scan(tmp_path, load_rules())
    msg = str(err.value)
    assert "2.x" in msg
    assert str(local_bin) in msg
    assert "1.31.0" in msg
    assert "rowan install-engine" in msg
    assert msg.count("1.31.0") == 1  # symlink + PATH entry deduplicated
    assert "\n" not in msg

    with pytest.raises(opengrep.OpengrepError) as cf_err:
        crossfile._Walk(tmp_path, load_rules(), [], set(), 60)
    assert str(cf_err.value) == msg


def test_no_opengrep_anywhere_raises_clear_error(tmp_path, monkeypatch):
    from rowan2.rules import load_rules

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("PATH", "")

    assert opengrep.find_opengrep() is None
    with pytest.raises(opengrep.OpengrepError) as err:
        opengrep.scan(tmp_path, load_rules())
    msg = str(err.value)
    assert "2.x" in msg
    assert "rowan install-engine" in msg
    assert "found " not in msg


@pytest.mark.skipif(os.name == "nt", reason="fake binaries are shell scripts")
def test_version_probe_is_cached_and_invalidates_when_binary_changes(tmp_path, monkeypatch):
    from rowan2.install_opengrep import PINNED_VERSION, default_prefix

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("PATH", "")
    install_opengrep._probe_version_cached.cache_clear()

    counter = tmp_path / "calls.txt"
    pinned = _fake_version_binary(
        default_prefix(PINNED_VERSION) / "bin" / "opengrep",
        f"echo x >> '{counter}'\necho 2.1.0",
    )

    assert opengrep.find_opengrep() == str(pinned)
    assert opengrep.find_opengrep() == str(pinned)
    assert opengrep._version(str(pinned)) == "2.1.0"
    assert len(counter.read_text(encoding="utf-8").splitlines()) == 1

    # Replacing the binary at the same path invalidates the cache.
    replacement = tmp_path / "replacement"
    _fake_version_binary(replacement, f"echo x >> '{counter}'\necho 1.31.0")
    os.replace(replacement, pinned)

    assert opengrep.find_opengrep() is None
    assert len(counter.read_text(encoding="utf-8").splitlines()) == 2


def test_dir_version_key_sorts_final_ahead_of_prerelease():
    names = ["v2.2.0-rc.1", "v2.2.0", "v2.1.0", "v2.2.0-alpha.2"]
    ordered = sorted(names, key=install_opengrep._dir_version_key, reverse=True)
    assert ordered[0] == "v2.2.0"
    assert ordered[-1] == "v2.1.0"


def test_candidate_paths_joins_path_entry_without_path_kwarg(tmp_path, monkeypatch):
    seen: list[tuple[str, dict]] = []
    rel_dir = Path("rel_bin")
    fake_bin = tmp_path / "rel_bin" / install_opengrep.BINARY_NAME
    fake_bin.parent.mkdir(parents=True)
    fake_bin.write_text("", encoding="utf-8")

    monkeypatch.setattr(Path, "home", lambda: tmp_path / "empty_home")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", f'"{rel_dir}"')

    def fake_which(cmd, **kwargs):
        seen.append((cmd, kwargs))
        return cmd

    monkeypatch.setattr(install_opengrep.shutil, "which", fake_which)
    candidates = install_opengrep._candidate_paths()

    assert seen == [(os.path.join(str(rel_dir), install_opengrep.BINARY_NAME), {})]
    assert candidates == [os.path.abspath(str(fake_bin))]


@pytest.mark.skipif(os.name == "nt", reason="fake binary is a shell script")
def test_probe_version_sanitizes_env_and_closes_stdin(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_TOKEN", "should-not-leak")
    install_opengrep._probe_version_cached.cache_clear()
    out_env = tmp_path / "env.txt"
    out_stdin = tmp_path / "stdin.txt"
    binary = _fake_version_binary(
        tmp_path / "opengrep",
        f"env > '{out_env}'\ncat > '{out_stdin}'\necho 2.1.0",
    )
    probe = install_opengrep._probe_binary(str(binary))
    assert probe.version == "2.1.0"
    assert "SECRET_TOKEN" not in out_env.read_text(encoding="utf-8")
    assert out_stdin.read_text(encoding="utf-8") == ""


def test_is_auto_discovered_matches_candidate_layout(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    engines = install_opengrep.engines_dir()
    assert install_opengrep.is_auto_discovered(engines / "v2.1.0" / "bin")
    assert install_opengrep.is_auto_discovered(tmp_path / ".local" / "bin")
    assert not install_opengrep.is_auto_discovered(engines / "nested" / "v2.1.0" / "bin")
    assert not install_opengrep.is_auto_discovered(tmp_path / "custom" / "bin")


def test_require_opengrep_and_self_test_locate_once(monkeypatch):
    from click.testing import CliRunner

    from rowan2.cli import main

    calls = 0

    def fake_locate():
        nonlocal calls
        calls += 1
        return None, "no compatible Opengrep 2.x binary found; run `rowan install-engine`"

    monkeypatch.setattr(opengrep, "locate_opengrep", fake_locate)
    with pytest.raises(opengrep.OpengrepError, match=r"2\.x"):
        opengrep.require_opengrep()
    assert calls == 1

    calls = 0
    result = CliRunner().invoke(main, ["self-test"])
    assert result.exit_code == 1
    assert calls == 1


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_two_stage_python_routes_only_matched_files_and_keeps_findings(tmp_path, monkeypatch):
    from rowan2.rules import load_rules

    (tmp_path / "vuln.py").write_text(
        "import subprocess\n"
        "import requests\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/run')\n"
        "def run():\n"
        "    cmd = request.args.get('cmd')\n"
        "    requests.get('https://example.com', verify=False)\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    real_run = opengrep._run
    calls: list[tuple[str, list[str]]] = []

    def spy_run(binary, rules_file, root, files, timeout, jobs):
        calls.append((Path(rules_file).name, list(files)))
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "_run", spy_run)
    res = opengrep.scan(tmp_path, load_rules())
    rule_ids = {(f.rule, f.flow[0].file) for f in res.findings}
    assert ("py-command-injection.http_input", "vuln.py") in rule_ids
    assert ("py-tls-verify-off", "vuln.py") in rule_ids
    assert all(f.flow[0].file != "clean.py" for f in res.findings)
    assert res.coverage["python"].files_parsed == 2
    assert res.coverage["python"].files_failed == 0

    stage1_calls = [files for name, files in calls if name == "stage1.yaml"]
    stage1b_calls = [(name, files) for name, files in calls if name.startswith("stage1b_")]
    stage2_calls = [(name, files) for name, files in calls if name.startswith("stage2_")]
    assert stage1_calls == [["clean.py", "vuln.py"]]
    assert any(
        name == "stage1b_http_input.yaml" and files == ["vuln.py"] for name, files in stage1b_calls
    )
    assert all(
        name not in ("stage1b_tool_param.yaml", "stage1b_llm_output.yaml")
        for name, _ in stage1b_calls
    )
    assert all("clean.py" not in files for _, files in stage1b_calls)
    assert any(name == "stage2_http_input.yaml" for name, _ in stage2_calls)
    assert all("clean.py" not in files for _, files in stage2_calls)


def test_py_source_hints_cover_all_python_sources():
    from rowan2.rules import Source, load_rules
    from rowan2.schema import SourceKind

    rs = load_rules()
    py_sources = [s for s in rs.sources if s.language == "python"]
    assert py_sources
    for s in py_sources:
        assert s.prefilter and s.prefilter.strip(), f"{s.id} is missing a prefilter"

    hints = opengrep.python_source_hints(rs)
    expected_kinds = {s.kind for s in py_sources}
    assert set(hints) == expected_kinds

    # If any Python source in a kind omits prefilter, that kind falls back (is omitted).
    extra = Source(
        id="py-no-prefilter-test",
        kind=SourceKind.http_input,
        language="python",
        reason="fallback test",
        opengrep={"pattern": "example.request"},
        prefilter=None,
    )
    rs_fallback = rs.model_copy(update={"sources": [*rs.sources, extra]})
    hints_fallback = opengrep.python_source_hints(rs_fallback)
    assert SourceKind.http_input not in hints_fallback
    assert set(hints_fallback) == expected_kinds - {SourceKind.http_input}


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_two_stage_python_credential_prefilter_routes_and_skips_stage1_rule(tmp_path, monkeypatch):
    from rowan2.rules import load_rules

    (tmp_path / "cred.py").write_text(
        "import logging\ndef login(password):\n    logging.info('pw=%s', password)\n",
        encoding="utf-8",
    )
    (tmp_path / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    real_run = opengrep._run
    stage1_yaml: list[str] = []
    cred_files: list[list[str]] = []

    def spy_run(binary, rules_file, root, files, timeout, jobs):
        rf = Path(rules_file)
        if rf.name == "stage1.yaml":
            stage1_yaml.append(rf.read_text(encoding="utf-8"))
        elif rf.name == "stage2_credential.yaml":
            cred_files.append(list(files))
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "_run", spy_run)
    res = opengrep.scan(tmp_path, load_rules())
    assert stage1_yaml and "__src__.credential" not in stage1_yaml[0]
    assert cred_files == [["cred.py"]]
    assert any(
        f.rule == "py-secret-in-log.credential" and f.flow[0].file == "cred.py"
        for f in res.findings
    )


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_two_stage_python_cache_reuses_saved_answers(tmp_path, monkeypatch):
    from rowan2.rules import load_rules

    target = tmp_path / "repo"
    target.mkdir()
    (target / "vuln.py").write_text(
        "import subprocess\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/run')\n"
        "def run():\n"
        "    cmd = request.args.get('cmd')\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (target / "clean.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "cache"))

    rs = load_rules()
    first = opengrep.scan(target, rs, cache=True)
    assert any(f.rule == "py-command-injection.http_input" for f in first.findings)

    calls = 0
    real_run = opengrep._run

    def spy_run(binary, rules_file, root, files, timeout, jobs):
        nonlocal calls
        calls += 1
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "_run", spy_run)
    second = opengrep.scan(target, rs, cache=True)
    assert calls == 0
    assert [(f.rule, f.flow[0].file, f.flow[0].line) for f in second.findings] == [
        (f.rule, f.flow[0].file, f.flow[0].line) for f in first.findings
    ]


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_two_stage_python_reuses_precomputed_py_source_files(tmp_path, monkeypatch):
    from rowan2.rules import load_rules
    from rowan2.schema import SourceKind

    (tmp_path / "vuln.py").write_text(
        "import subprocess\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/run')\n"
        "def run():\n"
        "    cmd = request.args.get('cmd')\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")

    real_run = opengrep._run
    stage1_yaml_seen: list[str] = []

    def spy_run(binary, rules_file, root, files, timeout, jobs):
        rf = Path(rules_file)
        if rf.name == "stage1.yaml":
            stage1_yaml_seen.append(rf.read_text(encoding="utf-8"))
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "_run", spy_run)
    res = opengrep.scan(
        tmp_path, load_rules(), py_source_files={SourceKind.http_input: {"vuln.py"}}
    )
    assert stage1_yaml_seen
    assert "__src__." not in stage1_yaml_seen[0]
    assert any(f.rule == "py-command-injection.http_input" for f in res.findings)


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_two_stage_python_stage2_timeout_marks_failed_and_skips_cache(tmp_path, monkeypatch):
    from rowan2.rules import load_rules

    target = tmp_path / "repo"
    target.mkdir()
    (target / "vuln.py").write_text(
        "import subprocess\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/run')\n"
        "def run():\n"
        "    cmd = request.args.get('cmd')\n"
        "    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "cache"))
    rs = load_rules()

    real_run = opengrep._run

    def stage2_times_out(binary, rules_file, root, files, timeout, jobs):
        if Path(rules_file).name.startswith("stage2_"):
            raise subprocess.TimeoutExpired(binary, timeout)
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "_run", stage2_times_out)
    res = opengrep.scan(target, rs, cache=True)
    cov = res.coverage["python"]
    assert cov.files_failed == 1
    assert cov.bounds_hit == 1
    assert cov.failed_files == ["vuln.py"]

    calls = 0

    def spy_run(binary, rules_file, root, files, timeout, jobs):
        nonlocal calls
        calls += 1
        return real_run(binary, rules_file, root, files, timeout, jobs)

    monkeypatch.setattr(opengrep, "_run", spy_run)
    res2 = opengrep.scan(target, rs, cache=True)
    assert calls >= 2
    assert res2.coverage["python"].files_failed == 0
    assert any(f.rule == "py-command-injection.http_input" for f in res2.findings)


def test_parse_trace_repairs_python_parenthesis_spans(tmp_path):
    src = 'def f(x):\n    y = (\n        x or "").strip()\n    z = x.strip()\n'
    py_file = tmp_path / "sample.py"
    py_file.write_text(src, encoding="utf-8")
    raw_src = py_file.read_bytes()

    broken = b'x or "").strip()'
    b_start = raw_src.index(broken)
    b_end = b_start + len(broken)
    ok = b"x.strip()"
    ok_start = raw_src.index(ok)
    ok_end = ok_start + len(ok)

    nodes = [
        {
            "kind": "intermediate",
            "location": {
                "path": "sample.py",
                "start": {"line": 3, "col": 9, "offset": b_start},
                "end": {"line": 3, "col": 25, "offset": b_end},
            },
            "content": broken.decode(),
        },
        {
            "kind": "sink",
            "location": {
                "path": "sample.py",
                "start": {"line": 4, "col": 9, "offset": ok_start},
                "end": {"line": 4, "col": 18, "offset": ok_end},
            },
            "content": ok.decode(),
        },
    ]
    tr = opengrep.parse_trace(nodes, root=tmp_path)
    assert tr.steps[0].snippet == '( x or "").strip()'
    assert tr.steps[0].line == 2
    assert tr.steps[0].column == 9
    assert tr.steps[1].snippet == "x.strip()"
    assert tr.steps[1].line == 4
    assert tr.steps[1].column == 9


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_scan_repairs_parenthesized_step_and_keeps_unrelated_id(tmp_path):
    from rowan2.rules import load_rules

    (tmp_path / "app.py").write_text(
        "import subprocess\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/a')\n"
        "def a():\n"
        "    cmd = (request.args.get('cmd') or '').strip()\n"
        "    return subprocess.run(cmd, shell=True)\n"
        "@app.route('/b')\n"
        "def b():\n"
        "    other = request.args.get('other').strip()\n"
        "    return subprocess.run(other, shell=True)\n",
        encoding="utf-8",
    )
    res = opengrep.scan(tmp_path, load_rules())
    by_sink = {f.sink.line: f for f in res.findings if f.rule == "py-command-injection.http_input"}
    assert 7 in by_sink and 11 in by_sink
    for step in by_sink[7].flow:
        assert step.snippet.count("(") == step.snippet.count(")")
    # Unrelated finding uses plain expression; snippet and column are untouched.
    assert by_sink[11].sink.snippet == "other"
    from rowan2.schema import fingerprint

    assert by_sink[11].id == fingerprint(
        by_sink[11].rule, by_sink[11].sink.file, by_sink[11].sink.snippet, by_sink[11].source_kind
    )


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_deeply_nested_python_pre_excluded_before_opengrep(tmp_path, monkeypatch):
    import time

    from rowan2.rules import load_rules

    (tmp_path / "ok.py").write_text("x = (1 + 2)\n", encoding="utf-8")
    parse_calls = 0
    real_parse = opengrep.parse_python

    def spy_parse(source, mode="exec"):
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(source, mode)

    monkeypatch.setattr(opengrep, "parse_python", spy_parse)
    skip = opengrep.excluded(tmp_path, ["ok.py"])
    assert skip == {}
    assert parse_calls == 0

    depth = opengrep.MAX_AST_DEPTH + 100
    (tmp_path / "comment_syntax.py").write_text(
        "# " + "(" * depth + "\nprint 1\n", encoding="utf-8"
    )
    monkeypatch.setattr(opengrep, "parse_python", real_parse)
    assert opengrep.excluded(tmp_path, ["comment_syntax.py"]) == {}

    (tmp_path / "deep.py").write_text(
        "x = " + "f(" * depth + "1" + ")" * depth + "\n", encoding="utf-8"
    )
    t0 = time.monotonic()
    res = opengrep.scan(tmp_path, load_rules())
    elapsed = time.monotonic() - t0
    assert elapsed < 10
    cov = res.coverage["python"]
    assert "deep.py" in cov.failed_files
    assert cov.files_parsed == 1


def test_discover_scans_root_dist_when_no_other_source_exists(tmp_path):
    from rowan2 import deps, models

    (tmp_path / "package.json").write_text(
        '{"name": "pkg", "main": "dist/index.js"}\n', encoding="utf-8"
    )
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("export const x = 1;\n", encoding="utf-8")
    (tmp_path / "dist" / "index.d.ts").write_text(
        "export declare const x: number;\n", encoding="utf-8"
    )
    (tmp_path / "dist" / "package.json").write_text('{"name": "inner"}\n', encoding="utf-8")
    (tmp_path / "dist" / "model.pkl").write_bytes(b"\x80\x04\x95")
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "helper.js").write_text("export const y = 2;\n", encoding="utf-8")

    assert opengrep.discover(tmp_path, {"typescript", "javascript"})[1] == [
        "build/helper.js",
        "dist/index.d.ts",
        "dist/index.js",
    ]
    assert opengrep.sources(tmp_path, {"javascript"}) == [
        "build/helper.js",
        "dist/index.js",
    ]
    assert deps.discover(tmp_path)[1] == ["dist/package.json", "package.json"]
    assert models.discover_models(tmp_path) == [
        "dist/model.pkl",
        "dist/package.json",
        "package.json",
    ]


def test_discover_scans_package_json_dist_beside_bin_shim_only(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name": "pkg", "main": "././dist/index.js", "bin": {"pkg": "./bin/cli.js"},'
        ' "exports": {"types": "./build/index.d.ts", "import": "./dist/index.js"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "cli.js").write_text('require("../dist/index.js");\n', encoding="utf-8")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "index.js").write_text("module.exports = {};\n", encoding="utf-8")
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "unused.js").write_text("module.exports = {};\n", encoding="utf-8")

    assert opengrep.discover(tmp_path, {"javascript"})[1] == [
        "bin/cli.js",
        "dist/index.js",
    ]


def test_discover_still_skips_dist_when_src_or_lib_or_routes_exists_or_excluded(tmp_path):
    # TS repo with src/ + dist/ still skips dist/, even when --exclude hides src/.
    ts_repo = tmp_path / "ts_repo"
    ts_repo.mkdir()
    (ts_repo / "package.json").write_text(
        '{"name": "pkg", "main": "dist/index.js"}\n', encoding="utf-8"
    )
    (ts_repo / "src").mkdir()
    (ts_repo / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (ts_repo / "dist").mkdir()
    (ts_repo / "dist" / "index.js").write_text("exports.x = 1;\n", encoding="utf-8")
    assert opengrep.discover(ts_repo, {"typescript", "javascript"})[1] == ["src/index.ts"]
    with opengrep.excluding(["src"]):
        assert opengrep.discover(ts_repo, {"typescript", "javascript"})[1] == []

    # JS repo with routes/ + dist/ still skips dist/.
    js_repo = tmp_path / "js_repo"
    js_repo.mkdir()
    (js_repo / "package.json").write_text(
        '{"name": "pkg", "main": "dist/bundle.js"}\n', encoding="utf-8"
    )
    (js_repo / "routes").mkdir()
    (js_repo / "routes" / "app.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (js_repo / "dist").mkdir()
    (js_repo / "dist" / "bundle.js").write_text("module.exports = 1;\n", encoding="utf-8")
    assert opengrep.discover(js_repo, {"javascript"})[1] == ["routes/app.js"]


def test_minified_keeps_license_and_single_line_sourcemap_bundles_skipped(tmp_path):
    import base64

    payload = base64.b64encode(b'{"version":3,"sources":["a.ts"],"mappings":"AAAA"}').decode()
    (tmp_path / "license_single.js").write_text(
        "/* @license */ "
        + "a=1;" * 700
        + f" //# sourceMappingURL=data:application/json;base64,{payload}\n",
        encoding="utf-8",
    )
    (tmp_path / "lf_single.js").write_text(
        "a=1;" * 625 + f"\n//# sourceMappingURL=data:application/json;base64,{payload}\n",
        encoding="utf-8",
    )
    (tmp_path / "crlf_single.js").write_bytes(
        (
            "a=1;" * 625 + f"\r\n//# sourceMappingURL=data:application/json;base64,{payload}\r\n"
        ).encode()
    )
    assert opengrep.excluded(tmp_path, ["license_single.js", "lf_single.js", "crlf_single.js"]) == {
        "license_single.js": False,
        "lf_single.js": False,
        "crlf_single.js": False,
    }


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_inline_sourcemap_does_not_trigger_minified_exclusion(tmp_path):
    import base64

    payload = base64.b64encode(
        b'{"version":3,"sources":["a.ts"],"mappings":"' + b"A" * 6000 + b'"}'
    )
    src = (
        'const express = require("express");\n'
        "const app = express();\n"
        'app.get("/", (req, res) => {\n'
        "  return eval(req.query.c);\n"
        "});\n"
        "//# sourceMappingURL=data:application/json;base64," + payload.decode("ascii") + "\n"
    )
    (tmp_path / "server.js").write_text(src, encoding="utf-8")
    (tmp_path / "bundle.min.js").write_text("x=1;\n", encoding="utf-8")
    (tmp_path / "single.js").write_text("x=1;" * 600 + "\n", encoding="utf-8")

    assert opengrep.excluded(tmp_path, ["server.js", "bundle.min.js", "single.js"]) == {
        "bundle.min.js": False,
        "single.js": False,
    }
    from rowan2.rules import load_rules

    res = opengrep.scan(tmp_path, load_rules())
    cov = res.coverage["javascript"]
    assert cov.files_parsed == 1
    assert cov.failed_files == ["bundle.min.js", "single.js"]
    assert [f.sink.file for f in res.findings] == ["server.js"]


@pytest.mark.skipif(opengrep.find_opengrep() is None, reason="Opengrep not found")
def test_dist_only_npm_package_crossfile_ts_arg_injection(tmp_path):
    from rowan2.rules import load_rules
    from rowan2.scan import scan

    (tmp_path / "package.json").write_text(
        '{"name": "dist-only-pkg", "main": "dist/index.js"}\n', encoding="utf-8"
    )
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "runner.js").write_text(
        'const { execFileSync } = require("child_process");\n'
        "function runGit(args) {\n"
        '  return execFileSync("git", args).toString();\n'
        "}\n"
        "module.exports = { runGit };\n",
        encoding="utf-8",
    )
    (tmp_path / "dist" / "index.js").write_text(
        'const express = require("express");\n'
        'const { runGit } = require("./runner");\n'
        "const app = express();\n"
        'app.get("/log", (req, res) => {\n'
        '  const args = ["log", String(req.query.ref)];\n'
        "  res.send(runGit(args));\n"
        "});\n",
        encoding="utf-8",
    )
    res = scan(tmp_path, load_rules())
    assert res.coverage["javascript"].files_parsed == 2
    hits = [(f.rule, f.sink.file) for f in res.findings]
    assert ("ts-arg-injection.http_input", "dist/runner.js") in hits
