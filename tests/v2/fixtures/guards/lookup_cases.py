"""Fixed-map lookup cases. A value looked up in a module-level dict whose keys
and values are constants, and that nothing changes, is one the code chose, so
the sink is safe whatever key the caller sent. Each guarded_* function must be
suppressed and each kept_* kept. The line marked `# sink: <expr>` is the sink;
the first parameter is the source and every name the function assigns is on
the flow. Never imported; the names it calls do not need to exist."""

import os

PLUGINS = {"csv": "csv_reader", "json": "json_reader"}
MIRROR_PLUGINS = {"csv": "csv_mirror"}
REPORTS = {"daily": "daily.txt", "weekly": "weekly.txt"}
BASE_DIR = "/srv/reports"
CHANGED = {"a": "a.example"}
ALIASED = {"a": "a.example"}
COMPUTED = {"a": os.environ.get("A_HOST")}
SPREAD = {**CHANGED, "b": "b.example"}


def register(key, host):
    CHANGED[key] = host


# Lookups in a fixed map: suppressed.


def guarded_assigned_lookup(name):
    module = PLUGINS[name]
    return __import__(f"plugins.{module}")  # sink: f"plugins.{module}"


def guarded_get_lookup(name):
    module = PLUGINS.get(name)
    return __import__(module)  # sink: module


def guarded_get_with_constant_default(name):
    module = PLUGINS.get(name, "csv_reader")
    return __import__(module)  # sink: module


def guarded_inline_lookup(name):
    return __import__(PLUGINS[name])  # sink: PLUGINS[name]


def guarded_conditional_map(name, mirror):
    table = MIRROR_PLUGINS if mirror else PLUGINS
    module = table[name]
    return __import__(module)  # sink: module


def guarded_path_lookup(name):
    return open(os.path.join(BASE_DIR, REPORTS[name]))  # sink: os.path.join(BASE_DIR, REPORTS[name])


# Near misses: kept.


def kept_default_is_the_key(name):
    # A miss hands the caller's value straight through.
    module = PLUGINS.get(name, name)
    return __import__(module)  # sink: module


def kept_map_changed_elsewhere(name):
    host = CHANGED[name]
    return fetch(host)  # sink: host


def kept_map_changed_through_an_alias(name):
    table = ALIASED
    table[name] = name
    host = table[name]
    return fetch(host)  # sink: host


def kept_values_not_constants(name):
    host = COMPUTED[name]
    return fetch(host)  # sink: host


def kept_spread_map(name):
    host = SPREAD[name]
    return fetch(host)  # sink: host


def kept_key_also_used_outside_the_lookup(name):
    return __import__(PLUGINS[name] + name)  # sink: PLUGINS[name] + name


def kept_reassigned_after_lookup(name, raw):
    module = PLUGINS[name]
    if raw:
        module = name
    return __import__(module)  # sink: module
