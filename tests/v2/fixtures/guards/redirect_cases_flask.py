"""Open redirect guard cases in a Flask file, read like cases.py. Werkzeug
drops a tab after the first slash ("/<tab>/evil.test" is sent as
"//evil.test"), so a hand-written relative-path check is no guard here;
Django's check still is."""

from django.utils.http import url_has_allowed_host_and_scheme
from flask import redirect, request


def guarded_redirect_django_check_in_flask(nxt):
    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.host}):
        return redirect("/")
    return redirect(nxt)  # sink: nxt


def kept_redirect_relative_in_flask(nxt):
    if not nxt.startswith("/") or nxt.startswith(("//", "/\\")):
        return redirect("/")
    return redirect(nxt)  # sink: nxt
