"""Cache saves (rowan2.opengrep._Runs, rowan2.resolve_py._save) must never
write through a planted file, and must skip a group/world-writable cache
directory instead of writing into it. No engine is needed: these tests
exercise only the save path, with the cache directory under tmp_path.

The save no longer uses a predictable temp name (see _write_cache), so
the planted-name test is stronger than issue #37's done-when: planting
the old `<store>.<pid>.tmp` name must neither be written through nor
block the save.
"""

import json
import os
import stat
from pathlib import Path

import pytest

from rowan2.opengrep import _Runs
from rowan2.resolve_py import _save


def _planted_pid_tmp(store: Path, victim: Path) -> Path:
    # The parent is pre-created here (unlike a real save, which creates it
    # 0700 itself), so pin its mode: under a 007 umask a plain mkdir
    # would be group-writable and the save would correctly refuse it.
    store.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        store.parent.chmod(0o755)
    tmp = store.with_name(f"{store.name}.{os.getpid()}.tmp")
    tmp.symlink_to(victim)
    return tmp


def test_runs_save_writes_and_leaves_no_tmp(tmp_path):
    store = tmp_path / "cache" / "opengrep-infile-x.json"
    runs = _Runs(tmp_path, store)
    runs.put("key", {"results": []})
    runs.save()
    assert json.loads(store.read_text(encoding="utf-8")) == {
        "format": 1,
        "answers": {"key": {"results": []}},
    }
    assert list((tmp_path / "cache").glob("*.tmp")) == []
    if os.name != "nt":
        assert stat.S_IMODE(store.stat().st_mode) == 0o600


def test_runs_save_ignores_planted_pid_tmp_symlink(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    store = tmp_path / "cache" / "opengrep-infile-x.json"
    store.parent.mkdir(parents=True)
    planted = _planted_pid_tmp(store, victim)
    runs = _Runs(tmp_path, store)
    runs.put("key", {"results": []})
    runs.save()
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert planted.is_symlink()  # left alone: the save never opened it
    assert store.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_runs_save_skips_group_writable_directory(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    cache.chmod(0o777)
    store = cache / "opengrep-infile-x.json"
    runs = _Runs(tmp_path, store)
    runs.put("key", {"results": []})
    runs.save()
    assert not store.exists()


def test_resolve_save_ignores_planted_pid_tmp_symlink(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    store = tmp_path / "cache" / "calls-x.json"
    store.parent.mkdir(parents=True)
    _planted_pid_tmp(store, victim)
    _save(store, {"env": "test"})
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert json.loads(store.read_text(encoding="utf-8")) == {"env": "test"}
