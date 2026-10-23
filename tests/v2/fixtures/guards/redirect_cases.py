"""Open redirect guard cases, read like cases.py: guarded_* is suppressed,
kept_* is kept, `# sink: <expr>` marks the sink and the first parameter is the
source. This file imports Django, not Flask or Werkzeug."""

import django.utils.http
from django.shortcuts import redirect
from django.utils.http import is_safe_url
from django.utils.http import url_has_allowed_host_and_scheme as safe_target
from myapp.security import url_has_allowed_host_and_scheme as own_check

HOME = "/"
ALLOWED = {"app.example"}


# Closed shapes with an exiting branch: suppressed.


def guarded_redirect_django_check(nxt):
    if not safe_target(nxt, allowed_hosts=ALLOWED):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def guarded_redirect_django_dotted_raise(nxt):
    if not django.utils.http.url_has_allowed_host_and_scheme(url=nxt, allowed_hosts={"a.test"}):
        raise ValueError(nxt)
    return redirect(nxt)  # sink: nxt


def guarded_redirect_legacy_is_safe_url(nxt):
    if not nxt or not is_safe_url(nxt, ALLOWED):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def guarded_redirect_relative_or(nxt):
    if not nxt.startswith("/") or nxt.startswith("//"):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def guarded_redirect_relative_not_and(nxt):
    if not (nxt.startswith(HOME) and not nxt.startswith(("//", "/\\"))):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def guarded_redirect_relative_branch(nxt):
    if nxt.startswith("/") and not nxt.startswith("//"):
        return redirect(nxt)  # sink: nxt
    return redirect(HOME)


# Unsound variants: kept.


def kept_redirect_slash_only(nxt):
    # "//evil.test" starts with "/".
    if not nxt.startswith("/"):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def kept_redirect_no_double_slash_only(nxt):
    # "https://evil.test" does not start with "//".
    if nxt.startswith("//"):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def kept_redirect_relative_either(nxt):
    # A disjunction proves neither half.
    if nxt.startswith("/") or not nxt.startswith("//"):
        return redirect(nxt)  # sink: nxt
    return redirect(HOME)


def kept_redirect_django_check_passes_exit(nxt):
    if safe_target(nxt, allowed_hosts=ALLOWED):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def kept_redirect_django_check_other_value(nxt, fallback):
    if not safe_target(fallback, allowed_hosts=ALLOWED):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def kept_redirect_django_hosts_from_value(nxt):
    # The allowed host is the target's own host, so every host passes.
    if not safe_target(nxt, allowed_hosts={urlparse(nxt).netloc}):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def kept_redirect_same_name_not_django(nxt):
    if not own_check(nxt, allowed_hosts=ALLOWED):
        return redirect(HOME)
    return redirect(nxt)  # sink: nxt


def kept_redirect_reassigned_after_check(nxt, other):
    if not safe_target(nxt, allowed_hosts=ALLOWED):
        return redirect(HOME)
    nxt = other
    return redirect(nxt)  # sink: nxt
