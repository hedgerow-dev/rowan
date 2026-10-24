"""Guard cases for validation done in a small repo helper. Each guarded_* function
must be suppressed and each kept_* must be kept, as in cases.py. A helper counts
when every path that returns a true value has passed a closed-shape check on the
parameter the caller's value binds to. Never imported."""

import functools
import os
import re

from flask import abort
from helper_lib import lib_unchecked, lib_valid_name

BASE_DIR = "/srv/data"
HELPER_HOSTS = ("a.example", "b.example")
HELPER_BLOCKED = ("evil.example",)


def valid_name(name):
    if not re.fullmatch(r"[a-z]{1,20}", name):
        return False
    return True


def inside_base(p):
    real = os.path.realpath(p)
    if not real.startswith(BASE_DIR + os.sep):
        return False
    return True


def allowed_host(host):
    if host in HELPER_HOSTS:
        return True
    return None


@functools.lru_cache(maxsize=64)
def cached_valid_name(name):
    if not re.fullmatch(r"[a-z]{1,20}", name):
        raise ValueError(name)
    return name


def true_on_unchecked_path(name):
    if not re.fullmatch(r"[a-z]{1,20}", name):
        return True
    return True


def early_true(name, trusted):
    if trusted:
        return True
    return re.fullmatch(r"[a-z]{1,20}", name)


def checks_second(first, second):
    if not re.fullmatch(r"[a-z]{1,20}", second):
        return False
    return True


def suffix_only(p):
    if not p.endswith(".txt"):
        return False
    return True


def not_blocked(host):
    if host in HELPER_BLOCKED:
        return False
    return True


def rebound(name):
    name = "fixed"
    if not re.fullmatch(r"[a-z]{1,20}", name):
        return False
    return True


async def async_valid(name):
    return re.fullmatch(r"[a-z]{1,20}", name)


def wrapped(func):
    return lambda value: True


@wrapped
def decorated_valid(name):
    return re.fullmatch(r"[a-z]{1,20}", name)


def cache(func):
    return lambda value: True


@cache
def not_a_functools_cache(name):
    return re.fullmatch(r"[a-z]{1,20}", name)


def twice(name):
    return re.fullmatch(r"[a-z]{1,20}", name)


twice = wrapped(twice)


def guarded_cmd_helper_exit(name):
    if not valid_name(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def guarded_path_helper_realpath(path):
    if not inside_base(path):
        raise PermissionError(path)
    return open(path)  # sink: path


def guarded_url_helper_branch(host):
    if allowed_host(host):
        return fetch(host)  # sink: host
    return None


def guarded_cmd_helper_cached_returns_value(name):
    if not cached_valid_name(name):
        return None
    os.system("ls " + name)  # sink: "ls " + name


def guarded_cmd_helper_imported(name):
    if not lib_valid_name(name):
        return None
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_true_on_unchecked_path(name):
    if not true_on_unchecked_path(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_early_true(name, trusted):
    if not early_true(name, trusted):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_other_parameter(name):
    if not checks_second(name, "fixed"):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_path_helper_endswith(path):
    if not suffix_only(path):
        raise PermissionError(path)
    return open(path)  # sink: path


def kept_url_helper_blocklist(host):
    if not not_blocked(host):
        return None
    return fetch(host)  # sink: host


def kept_cmd_helper_rebinds_parameter(name):
    if not rebound(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_unresolved(name):
    if not unknown_validator(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_async(name):
    # Without await the call is a coroutine, which is always true.
    if not async_valid(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_decorated(name):
    if not decorated_valid(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_rebound_name(name):
    if not twice(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_shadowed(name, valid_name):
    if not valid_name(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_imported_unchecked(name):
    if not lib_unchecked(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


def kept_cmd_helper_other_cache_decorator(name):
    if not not_a_functools_cache(name):
        abort(400)
    os.system("ls " + name)  # sink: "ls " + name


# A helper that checks os.path.join(BASE, x) proves nothing about x itself.

OTHER_DIR = "/srv/private"


def ok_under_base(p):
    full = os.path.realpath(os.path.join(BASE_DIR, p))
    return full.startswith(BASE_DIR + "/")


def check_under_base(p):
    full = os.path.realpath(os.path.join(BASE_DIR, p))
    if not full.startswith(BASE_DIR + "/"):
        raise ValueError(p)


def resolve_under_base(p):
    full = os.path.realpath(os.path.join(BASE_DIR, p))
    if not full.startswith(BASE_DIR + "/"):
        raise ValueError(p)
    return full


def kept_path_join_helper_open_bare(p):
    if not ok_under_base(p):
        raise ValueError(p)
    return open(p)  # sink: p


def kept_path_join_helper_open_other_base(p):
    if not ok_under_base(p):
        raise ValueError(p)
    return open(os.path.join(OTHER_DIR, p))  # sink: os.path.join(OTHER_DIR, p)


def kept_path_join_raiser_open_bare(p):
    check_under_base(p)
    return open(p)  # sink: p


def kept_path_helper_realpath_open_join(path):
    if not inside_base(path):
        raise PermissionError(path)
    return open(os.path.join(BASE_DIR, path))  # sink: os.path.join(BASE_DIR, path)


def guarded_path_helper_regex_open_join(name):
    if not valid_name(name):
        abort(400)
    return open(os.path.join(BASE_DIR, name))  # sink: os.path.join(BASE_DIR, name)


def checked_relative(p):
    if not os.path.realpath(p).startswith(BASE_DIR + "/"):
        raise ValueError(p)
    return p


def checked_relative_named(p):
    if not re.fullmatch(r"[a-z]{1,20}", p):
        raise ValueError(p)
    return p


def checked_relative_by_helper(p):
    if not valid_name(p):
        abort(400)
    return p
