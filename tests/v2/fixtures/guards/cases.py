"""Guard check cases. Each function named guarded_* must be suppressed and each
kept_* must be kept. The line marked `# sink: <expr>` is the sink, and <expr> is
the expression Opengrep reports there. The first parameter is the source.
Never imported; the names it calls do not need to exist."""

import os
import re
import sys
from pathlib import Path

from flask import abort

ALLOWED_HOSTS = {"a.example", "b.example"}
BLOCKED_HOSTS = {"evil.example"}
BASE_DIR = "/srv/data"
NAME_PATTERN = r"[a-z]{1,20}"
NAME_RE = re.compile(NAME_PATTERN)


# Closed shapes with an exiting branch: suppressed.


def guarded_not_in_const(host):
    if host not in ALLOWED_HOSTS:
        return None
    return fetch(host)  # sink: host


def guarded_not_in_literal(host):
    if host not in ("a.example", "b.example"):
        raise ValueError("unknown host")
    return fetch(host)  # sink: host


def guarded_in_blocklist(host):
    if host in BLOCKED_HOSTS:
        return None
    return fetch(host)  # sink: host


def guarded_startswith(path):
    if not path.startswith(BASE_DIR):
        raise PermissionError(path)
    return open(path)  # sink: path


def guarded_endswith_literal(name):
    if not name.endswith(".txt"):
        return None
    return open(name)  # sink: name


def guarded_realpath_startswith(path):
    if not os.path.realpath(path).startswith(BASE_DIR + os.sep):
        raise PermissionError(path)
    return open(path)  # sink: path


def guarded_abspath_join_startswith(name):
    if not os.path.abspath(os.path.join(BASE_DIR, name)).startswith(BASE_DIR):
        return None
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def guarded_regex_fullmatch_abort(name):
    if not re.fullmatch(r"[a-z]{1,20}", name):
        abort(400)
    return run(name)  # sink: name


def guarded_regex_const_is_none(name):
    if re.match(NAME_PATTERN, name) is None:
        return None
    return run(name)  # sink: name


def guarded_compiled_match(name):
    if not NAME_RE.match(name):
        raise ValueError(name)
    return run(name)  # sink: name


def guarded_is_relative_to(path):
    if not Path(path).resolve().is_relative_to(BASE_DIR):
        raise PermissionError(path)
    return open(path)  # sink: path


def guarded_commonpath(path):
    full = os.path.realpath(os.path.join(BASE_DIR, path))
    if os.path.commonpath([BASE_DIR, full]) != BASE_DIR:
        raise PermissionError(path)
    return open(full)  # sink: full


def guarded_isdigit(user_id):
    if not user_id.isdigit():
        return None
    return db.execute("SELECT * FROM users WHERE id = " + user_id)  # sink: "SELECT * FROM users WHERE id = " + user_id


def guarded_isinstance(count):
    if not isinstance(count, (int, float)):
        raise TypeError("count")
    return db.execute(f"SELECT * FROM t LIMIT {count}")  # sink: f"SELECT * FROM t LIMIT {count}"


def guarded_or_isidentifier(column):
    if not column or not column.isidentifier():
        sys.exit(1)
    return db.execute("SELECT " + column)  # sink: "SELECT " + column


def guarded_alias(url):
    checked = url
    if checked not in ALLOWED_HOSTS:
        return None
    return fetch(url)  # sink: url


def guarded_sink_nested_after(host, flag):
    if host not in ALLOWED_HOSTS:
        return None
    if flag:
        return fetch(host)  # sink: host
    return None


def guarded_continue_same_loop(names):
    for name in names:
        if not name.isalnum():
            continue
        run(name)  # sink: name


# Not guards: kept.


def kept_branch_picker(url):
    if is_anthropic_url(url):
        return call_anthropic(url)
    else:
        return fetch(url)  # sink: url


def kept_allowlist_hit_returns(host):
    if host in ALLOWED_HOSTS:
        return fetch_cached(host)
    return fetch(host)  # sink: host


def kept_guard_in_sibling_branch(host, mode):
    if mode == "strict":
        if host not in ALLOWED_HOSTS:
            return None
    else:
        return fetch(host)  # sink: host
    return None


def kept_guard_after_sink(host):
    data = fetch(host)  # sink: host
    if host not in ALLOWED_HOSTS:
        return None
    return data


def kept_guard_on_other_variable(host, port):
    if port not in ALLOWED_HOSTS:
        return None
    return fetch(host)  # sink: host


def kept_generic_predicate(host):
    if not validate(host):
        return None
    return fetch(host)  # sink: host


def kept_branch_only_logs(host):
    if host not in ALLOWED_HOSTS:
        log.warning("unknown host %s", host)
    return fetch(host)  # sink: host


def kept_continue_sink_after_loop(names):
    for name in names:
        if not name.isalnum():
            continue
        print(name)
    run(name)  # sink: name


def kept_reassigned_after_guard(host):
    if host not in ALLOWED_HOSTS:
        return None
    host = next_host()
    return fetch(host)  # sink: host


def kept_reassigned_later_in_loop(host):
    if host not in ALLOWED_HOSTS:
        return None
    while True:
        fetch(host)  # sink: host
        host = next_host()


def kept_alias_reassigned(url, other):
    checked = url
    if other:
        checked = other
    if checked not in ALLOWED_HOSTS:
        return None
    return fetch(url)  # sink: url


def kept_raise_swallowed(host):
    try:
        if host not in ALLOWED_HOSTS:
            raise ValueError(host)
    except ValueError:
        pass
    return fetch(host)  # sink: host


def kept_prefix_on_variable(path, base):
    if not path.startswith(base):
        return None
    return open(path)  # sink: path


def kept_second_local_unguarded(host, path):
    if host not in ALLOWED_HOSTS:
        return None
    return fetch(host + path)  # sink: host + path


def kept_unnamed_membership(host):
    if host not in hosts:
        return None
    return fetch(host)  # sink: host


def kept_and_is_not_a_guard(column, strict):
    if strict and not column.isidentifier():
        return None
    return db.execute("SELECT " + column)  # sink: "SELECT " + column


# Path traversal (CWE-22): a prefix check needs a value with `..` collapsed.


def guarded_path_realpath_then_startswith(name):
    full = os.path.realpath(os.path.join(BASE_DIR, name))
    if not full.startswith(BASE_DIR + os.sep):
        raise PermissionError(name)
    return open(full)  # sink: full


def kept_path_plain_startswith(path):
    if not path.startswith(BASE_DIR):
        raise PermissionError(path)
    return open(path)  # sink: path
