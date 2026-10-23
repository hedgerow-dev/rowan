"""Django's url_has_allowed_host_and_scheme in the containment and
conditional-expression forms LoginView and the docs use."""

from django.http import HttpResponseRedirect
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme


def login_done(request):
    nxt = request.GET.get("next", "")
    if url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):
        return HttpResponseRedirect(nxt)
    return HttpResponseRedirect("/")


def logout_done(request):
    nxt = request.POST.get("next", "")
    target = nxt if url_has_allowed_host_and_scheme(url=nxt, allowed_hosts=None) else "/"
    return redirect(target)


def switch(request):
    nxt = request.GET["next"]
    if request.user.is_authenticated and url_has_allowed_host_and_scheme(nxt, None):
        return redirect(nxt)
    else:
        return redirect("/")
