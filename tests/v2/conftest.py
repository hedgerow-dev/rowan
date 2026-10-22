import pytest


@pytest.fixture(autouse=True)
def _private_resolver_cache(tmp_path, monkeypatch):
    """Keep the resolver cache out of the user's real cache directory."""
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "rowan2-cache"))
