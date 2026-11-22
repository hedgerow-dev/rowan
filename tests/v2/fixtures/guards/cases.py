"""Guard check cases. Each function named guarded_* must be suppressed and each
kept_* must be kept. The line marked `# sink: <expr>` is the sink, and <expr> is
the expression Opengrep reports there. The first parameter is the source.
Never imported; the names it calls do not need to exist."""

import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote

from config import IMPORTED_HOSTS
from flask import abort

ALLOWED_HOSTS = {"a.example", "b.example"}
BLOCKED_HOSTS = {"evil.example"}
TUPLE_HOSTS = ("a.example", "b.example")
MUTABLE_HOSTS = {"a.example"}
REBOUND_HOSTS = ("a.example",)
HOST_TEXT = "a.example,b.example"
BASE_DIR = "/srv/data"
API_BASE = "https://api.example.com/v1/"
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


def kept_in_blocklist(host):
    # A blocklist cannot name every bad host.
    if host in BLOCKED_HOSTS:
        return None
    return fetch(host)  # sink: host


def kept_startswith_not_a_url_prefix(path):
    if not path.startswith(BASE_DIR):
        raise PermissionError(path)
    return open(path)  # sink: path


def kept_endswith_literal(name):
    if not name.endswith(".txt"):
        return None
    return open(name)  # sink: name


def guarded_path_realpath_startswith(path):
    if not os.path.realpath(path).startswith(BASE_DIR + os.sep):
        raise PermissionError(path)
    return open(path)  # sink: path


def kept_path_abspath_join_no_separator(name):
    if not os.path.abspath(os.path.join(BASE_DIR, name)).startswith(BASE_DIR):
        return None
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def guarded_regex_fullmatch_abort(name):
    if not re.fullmatch(r"[a-z]{1,20}", name):
        abort(400)
    return run(name)  # sink: name


def kept_regex_match_unanchored_const(name):
    if re.match(NAME_PATTERN, name) is None:
        return None
    return run(name)  # sink: name


def kept_compiled_match(name):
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


def guarded_sql_isdigit(user_id):
    if not user_id.isdigit():
        return None
    return db.execute("SELECT * FROM users WHERE id = " + user_id)  # sink: "SELECT * FROM users WHERE id = " + user_id


def guarded_sql_isinstance(count):
    if not isinstance(count, (int, float)):
        raise TypeError("count")
    return db.execute(f"SELECT * FROM t LIMIT {count}")  # sink: f"SELECT * FROM t LIMIT {count}"


def guarded_sql_or_isidentifier(column):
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


def guarded_cmd_continue_same_loop(names):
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


# Regex guards: the whole value must match.


def guarded_compiled_fullmatch(name):
    if not NAME_RE.fullmatch(name):
        raise ValueError(name)
    return run(name)  # sink: name


def guarded_regex_match_end_anchored(name):
    if re.match(r"[a-z]{1,20}$", name) is None:
        return None
    return run(name)  # sink: name


def guarded_regex_search_both_anchored(name):
    if not re.search(r"\A[a-z]{1,20}\Z", name):
        abort(400)
    return run(name)  # sink: name


def kept_regex_search_unanchored(name):
    # "abc; rm -rf /" contains a match.
    if not re.search(r"[a-z]+", name):
        abort(400)
    return run(name)  # sink: name


def kept_regex_search_end_only(name):
    if not re.search(r"[a-z]+$", name):
        abort(400)
    return run(name)  # sink: name


def kept_regex_match_alternation(name):
    # Each branch has one anchor: "b; rm -rf /" matches ^b.
    if not re.match(r"^b|[a-z]+$", name):
        abort(400)
    return run(name)  # sink: name


def kept_regex_match_multiline(name):
    # Under re.M, $ matches before the first newline: "abc\nrm -rf /".
    if not re.match(r"^[a-z]+$", name, re.M):
        abort(400)
    return run(name)  # sink: name


# Prefix guards: only for a path or a URL, and only up to a boundary.


def guarded_url_prefix(url):
    if not url.startswith("https://api.example.com/"):
        return None
    return fetch(url)  # sink: url


def guarded_url_prefix_const(url):
    if not url.startswith(API_BASE):
        return None
    return fetch(url)  # sink: url


def kept_url_prefix_without_slash(url):
    # "https://api.example.com.evil.net/" passes.
    if not url.startswith("https://api.example.com"):
        return None
    return fetch(url)  # sink: url


def kept_cmd_startswith(cmd):
    # "ls; rm -rf /" passes.
    if not cmd.startswith("ls"):
        return None
    return os.system(cmd)  # sink: cmd


def kept_path_collapsed_prefix_without_separator(name):
    # "/srv/data-evil/x" passes.
    full = os.path.realpath(os.path.join(BASE_DIR, name))
    if not full.startswith(BASE_DIR):
        raise PermissionError(name)
    return open(full)  # sink: full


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


# Containment shapes compare path parts, so the path must be collapsed first.


def kept_path_is_relative_to_unresolved(path):
    # Path("/srv/data/../../etc/passwd").is_relative_to("/srv/data") is True.
    if not Path(path).is_relative_to(BASE_DIR):
        raise PermissionError(path)
    return open(path)  # sink: path


def kept_path_commonpath_unresolved(path):
    if os.path.commonpath([BASE_DIR, path]) != BASE_DIR:
        raise PermissionError(path)
    return open(path)  # sink: path


def kept_path_commonprefix(path):
    # commonprefix compares characters: "/srv/data2" passes for BASE_DIR "/srv/data".
    full = os.path.realpath(os.path.join(BASE_DIR, path))
    if os.path.commonprefix([BASE_DIR, full]) != BASE_DIR:
        raise PermissionError(path)
    return open(full)  # sink: full


# Predicate helpers: a function that returns a closed-shape check of a parameter.


def is_inside(child, parent):
    """True when child resolves to a path under parent."""
    return parent.resolve() in child.resolve().parents


def is_inside_unresolved(child, parent):
    return parent in child.parents


def guarded_path_helper_predicate(path):
    if not is_inside(Path(path), Path(BASE_DIR)):
        raise PermissionError(path)
    return open(path)  # sink: path


def guarded_path_helper_predicate_branch(path):
    if is_inside(Path(path), Path(BASE_DIR)) and os.path.isfile(path):
        return open(path)  # sink: path
    return None


def kept_path_helper_predicate_unresolved(path):
    if not is_inside_unresolved(Path(path), Path(BASE_DIR)):
        raise PermissionError(path)
    return open(path)  # sink: path


def kept_path_helper_predicate_other_argument(path):
    # The helper checks its first parameter; path is passed as the base.
    if not is_inside(Path(BASE_DIR), Path(path)):
        raise PermissionError(path)
    return open(path)  # sink: path


# The sink inside the branch a closed-shape check selects.


def guarded_branch_allowlist(host):
    if host in ALLOWED_HOSTS:
        return fetch(host)  # sink: host
    return None


def kept_branch_or(host, flag):
    if host in ALLOWED_HOSTS or flag:
        return fetch(host)  # sink: host
    return None


def kept_branch_else(host):
    if host in ALLOWED_HOSTS:
        return None
    else:
        return fetch(host)  # sink: host


# Helpers that raise unless the value passes a check, called as a statement.


def check_in_base(path):
    resolved = os.path.realpath(path)
    if not resolved.startswith(BASE_DIR + os.sep):
        raise PermissionError(path)


def check_translated(path):
    try:
        check_in_base(path)
    except PermissionError as exc:
        raise ValueError(str(exc)) from exc


def check_soft(path):
    if not os.path.realpath(path).startswith(BASE_DIR + os.sep):
        return False
    return True


def guarded_path_raising_helper(path):
    check_in_base(path)
    return open(path)  # sink: path


def guarded_path_raising_helper_translated(path):
    check_translated(path)
    return open(path)  # sink: path


def kept_path_helper_that_returns(path):
    check_soft(path)
    return open(path)  # sink: path


def kept_path_raising_helper_on_other_value(path, other):
    check_in_base(other)
    return open(path)  # sink: path


# A number is no SSRF guard: http://2130706433/ is 127.0.0.1, and "localhost"
# is alphanumeric.


def kept_url_isdigit(port):
    if not port.isdigit():
        return None
    return fetch("http://" + port)  # sink: "http://" + port


def kept_url_isalnum(host):
    if not host.isalnum():
        return None
    return fetch("http://" + host)  # sink: "http://" + host


# open(3) reads file descriptor 3: a number is no path guard, a digit string is.


def kept_path_isinstance_int(fd):
    if not isinstance(fd, int):
        return None
    return open(fd)  # sink: fd


def guarded_path_isdigit(name):
    if not name.isdigit():
        return None
    return open(name)  # sink: name


# A prefix that is only a separator admits every absolute path.


def kept_path_prefix_only_separator(name):
    full = os.path.realpath(name)
    if not full.startswith(os.sep):
        raise PermissionError(name)
    return open(full)  # sink: full


def kept_path_prefix_only_slash(name):
    if not os.path.realpath(name).startswith("/"):
        raise PermissionError(name)
    return open(name)  # sink: name


# A store that can run between the guard and the sink cancels the guard.


def kept_else_reassigns(host, other):
    if host not in ALLOWED_HOSTS:
        return None
    else:
        host = other
    return fetch(host)  # sink: host


def kept_elif_reassigns(host, other, flag):
    if host not in ALLOWED_HOSTS:
        return None
    elif flag:
        host = other
    return fetch(host)  # sink: host


def kept_store_on_sink_line(host, other):
    if host not in ALLOWED_HOSTS:
        return None
    host = other; return fetch(host)  # sink: host


def kept_sink_result_stored_in_loop(host):
    if host not in ALLOWED_HOSTS:
        return None
    while True:
        host = fetch(host)  # sink: host


def kept_nonlocal_closure(host, other):
    def change():
        nonlocal host
        host = other

    if host not in ALLOWED_HOSTS:
        return None
    change()
    return fetch(host)  # sink: host


# An allowlist is a literal, or a module-level constant collection that nothing
# changes.


def guarded_tuple_constant_logged(host):
    log.info("allowed: %s", TUPLE_HOSTS)
    if host not in TUPLE_HOSTS:
        return None
    return fetch(host)  # sink: host


def add_host(extra):
    MUTABLE_HOSTS.add(extra)


def reset_hosts(extra):
    global REBOUND_HOSTS
    REBOUND_HOSTS = (extra,)


def kept_membership_mutated(host):
    if host not in MUTABLE_HOSTS:
        return None
    return fetch(host)  # sink: host


def kept_membership_rebound(host):
    if host not in REBOUND_HOSTS:
        return None
    return fetch(host)  # sink: host


def kept_membership_imported(host):
    if host not in IMPORTED_HOSTS:
        return None
    return fetch(host)  # sink: host


def kept_membership_in_string(host):
    # A substring test: "a" passes.
    if host not in HOST_TEXT:
        return None
    return fetch(host)  # sink: host


# A containment check on os.path.join(BASE, x) proves where join(BASE, x) is, not x:
# open(x) reads relative to the working directory, and another base is another tree.

OTHER_DIR = "/srv/private"


def kept_path_join_checked_open_bare(p):
    full = os.path.realpath(os.path.join(BASE_DIR, p))
    if not full.startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(p)  # sink: p


def kept_path_join_checked_open_other_base(p):
    full = os.path.realpath(os.path.join(BASE_DIR, p))
    if not full.startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(OTHER_DIR, p))  # sink: os.path.join(OTHER_DIR, p)


def guarded_path_join_checked_open_same_join(p):
    if not os.path.realpath(os.path.join(BASE_DIR, p)).startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(BASE_DIR, p))  # sink: os.path.join(BASE_DIR, p)


def guarded_path_join_derived_open_same_join(p):
    full = os.path.realpath(os.path.join(BASE_DIR, p))
    if not full.startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(BASE_DIR, p))  # sink: os.path.join(BASE_DIR, p)


def kept_path_join_inline_check_open_bare(p):
    if not os.path.realpath(os.path.join(BASE_DIR, p)).startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(p)  # sink: p


def kept_path_join_inline_check_open_other_base(p):
    if not os.path.realpath(os.path.join(BASE_DIR, p)).startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(OTHER_DIR, p))  # sink: os.path.join(OTHER_DIR, p)


# The reverse: a containment check on x itself says nothing about join(BASE, x). With
# x = "../../etc/passwd" and a working directory deep inside BASE_DIR, realpath(x)
# passes while join(BASE_DIR, x) escapes. A shape check on x still covers the join.


def kept_path_realpath_checked_open_join(p):
    if not os.path.realpath(p).startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(BASE_DIR, p))  # sink: os.path.join(BASE_DIR, p)


def guarded_path_regex_open_join(name):
    if not re.fullmatch(r"[a-z]{1,20}", name):
        raise PermissionError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


# A name derived from x before x (or the join's base) is assigned again says
# nothing about the new x.


def kept_path_derived_then_reassigned(p, q):
    full = os.path.realpath(os.path.join(BASE_DIR, p))
    p = q
    if not full.startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(BASE_DIR, p))  # sink: os.path.join(BASE_DIR, p)


def kept_path_derived_then_base_reassigned(p):
    base = BASE_DIR
    full = os.path.realpath(os.path.join(base, p))
    base = "/"
    if not full.startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(base, p))  # sink: os.path.join(base, p)


# The join and its normalization in two steps still check the join the sink reads.


def guarded_path_join_then_realpath_open_same_join(p):
    joined = os.path.join(BASE_DIR, p)
    real = os.path.realpath(joined)
    if not real.startswith(BASE_DIR + os.sep):
        raise PermissionError(p)
    return open(os.path.join(BASE_DIR, p))  # sink: os.path.join(BASE_DIR, p)


# Shapes added in the 2026-10-29 review (#35): each looks like a guard and is not.


def kept_first_word_allowlist(cmd):
    if cmd.split()[0] not in ALLOWED_HOSTS:  # only the first word is checked
        return None
    return run(cmd)  # sink: cmd


def kept_assert_swallowed(name):
    try:
        assert re.fullmatch(NAME_PATTERN, name)
    except AssertionError:
        pass
    return open_file(name)  # sink: name


def kept_check_result_ignored(name):
    re.fullmatch(NAME_PATTERN, name)
    return open_file(name)  # sink: name


def kept_dead_check(name):
    if not re.fullmatch(NAME_PATTERN, name) and False:
        return None
    return open_file(name)  # sink: name


# A name with no separator and no "..", checked by rejecting them (langflow
# lfx/cli/flow_store.py:95, services/storage/local.py:49).


def guarded_path_no_separators_join(name):
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def guarded_path_no_separators_leading_dot(name):
    if "/" in name or "\\" in name or name.startswith("."):
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_separators_without_dots(name):
    # ".." passes, and climbs one level.
    if "/" in name or "\\" in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_dots_without_backslash(name):
    if "/" in name or ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_no_separators_other_name(name, other):
    if "/" in other or "\\" in other or ".." in other:
        raise ValueError(other)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_separators_and(name):
    if "/" in name and "\\" in name and ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


# A relative path with no "..": it may hold "/" and name a subfolder, but cannot
# climb out of whatever it is joined onto. Absolute must be ruled out for "\\" as
# well as "/" (os.path.isabs, Path.is_absolute, or both prefixes): on Windows "\\srv"
# replaces the base in a join.


def guarded_path_relative_isabs_no_dotdot(name):
    if os.path.isabs(name) or ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def guarded_path_relative_both_prefixes_no_dotdot(name):
    if name.startswith(("/", "\\")) or ".." in name:
        abort(400)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def guarded_path_relative_parts(name):
    if Path(name).is_absolute() or ".." in Path(name).parts:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_relative_slash_prefix_only(name):
    # "\\srv\\x" passes, and is rooted on Windows.
    if name.startswith("/") or ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_relative_without_dotdot_check(name):
    if os.path.isabs(name):
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_dotdot_without_absolute_check(name):
    # "/etc/passwd" has no "..", and replaces the base in the join.
    if ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_relative_and(name):
    if os.path.isabs(name) and ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_relative_dotdot_split_on_slash(name):
    # "a\\..\\..\\x" has no ".." between slashes, and climbs on Windows.
    if os.path.isabs(name) or ".." in name.split("/"):
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_relative_decoded_at_sink(name):
    if os.path.isabs(name) or ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, unquote(name)))  # sink: os.path.join(BASE_DIR, unquote(name))


def kept_path_relative_other_name(name, other):
    if os.path.isabs(other) or ".." in other:
        raise ValueError(other)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


# A check after a `try` whose handlers all leave (langflow api/v1/flows_helpers.py
# _get_safe_flow_path), and against a base resolved at run time.


def guarded_path_realpath_in_try(p):
    try:
        real = os.path.realpath(p)
    except OSError as e:
        raise ValueError(p) from e
    if not real.startswith(BASE_DIR + "/"):
        raise ValueError(p)
    return open(real)  # sink: real


def kept_path_check_in_swallowing_try(p):
    real = os.path.realpath(p)
    try:
        if not real.startswith(BASE_DIR + "/"):
            raise ValueError(p)
    except ValueError:
        pass
    return open(real)  # sink: real


def guarded_path_runtime_base_or_equal(p, base):
    root = os.path.realpath(base)
    real = os.path.realpath(p)
    if real != root and not real.startswith(root + os.sep):
        raise ValueError(p)
    return open(real)  # sink: real


def kept_path_runtime_base_not_resolved(p, base):
    # base may be "" (prefix "/") or hold "..".
    real = os.path.realpath(p)
    if real != base and not real.startswith(base + os.sep):
        raise ValueError(p)
    return open(real)  # sink: real


def kept_path_runtime_base_other_equal(p, base, other):
    root = os.path.realpath(base)
    real = os.path.realpath(p)
    if real != other and not real.startswith(root + os.sep):
        raise ValueError(p)
    return open(real)  # sink: real


def kept_path_base_from_checked_value(p):
    # The base is the value's own directory, so every value is under it.
    real = os.path.realpath(p)
    root = os.path.realpath(os.path.dirname(real))
    if real != root and not real.startswith(root + os.sep):
        raise ValueError(p)
    return open(real)  # sink: real


def clean_name(name):
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError(name)
    return unquote(name)


def kept_path_checked_then_rebound_by_helper(name):
    # The helper checks name, then returns it decoded: "%2e%2e%2fetc" passes.
    name = clean_name(name)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def kept_path_built_through_decoding_call(name):
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError(name)
    path = BASE_DIR + "/" + unquote(name)
    return open(path)  # sink: path


def kept_path_no_separators_decoded_at_sink(name):
    # "%2e%2e%2fetc%2fpasswd" has no "/" or "..", then decodes into them.
    if "/" in name or "\\" in name or ".." in name:
        raise ValueError(name)
    return open(os.path.join(BASE_DIR, unquote(name)))  # sink: os.path.join(BASE_DIR, unquote(name))


def kept_path_base_from_source_dirname(p):
    real = os.path.realpath(p)
    parent = os.path.dirname(p)
    root = os.path.realpath(parent)
    if real != root and not real.startswith(root + os.sep):
        raise ValueError(p)
    return open(real)  # sink: real


def kept_path_built_with_unchecked_field(flow_id, req):
    if "/" in flow_id or "\\" in flow_id or ".." in flow_id:
        raise ValueError(flow_id)
    path = BASE_DIR + "/" + flow_id + "/" + req.filename
    return open(path)  # sink: path
