"""Helpers imported by helper_cases.py."""

import re

NAME_RE = re.compile(r"[a-z]{1,20}")


def lib_valid_name(name):
    if NAME_RE.fullmatch(name):
        return True
    return False


def lib_unchecked(name):
    NAME_RE.fullmatch(name)
    return True
