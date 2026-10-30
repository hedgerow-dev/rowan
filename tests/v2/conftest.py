import pytest


@pytest.fixture(autouse=True, scope="module")
def _private_module_cache(tmp_path_factory):
    """The same for module-scoped fixtures, such as test_rules' fixture_scan, which run
    before the per-test cache below is set. Autouse, so it comes before them."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("ROWAN2_CACHE_DIR", str(tmp_path_factory.mktemp("rowan2-cache")))
        yield


@pytest.fixture(autouse=True)
def _private_resolver_cache(tmp_path, monkeypatch):
    """Keep the resolver cache out of the user's real cache directory."""
    monkeypatch.setenv("ROWAN2_CACHE_DIR", str(tmp_path / "rowan2-cache"))
