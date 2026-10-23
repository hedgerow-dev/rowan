"""Django and FastAPI redirects to a request-chosen URL."""

from django.http import HttpResponseRedirect
from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme
from fastapi import FastAPI
from fastapi.responses import RedirectResponse

app = FastAPI()


def logout(request):
    return HttpResponseRedirect(request.GET.get("next", "/"))  # expect: http_input


def switch_language(request):
    return redirect(request.POST["return_to"])  # expect: http_input


def checked_but_inverted(request):
    nxt = request.GET.get("next", "")
    if url_has_allowed_host_and_scheme(nxt, allowed_hosts=None):
        return redirect("/")
    else:
        return redirect(nxt)  # expect: http_input


@app.get("/go")
def go(url: str):
    return RedirectResponse(url=url)  # expect: http_input


@app.get("/back")
async def back(to: str):
    return RedirectResponse(f"{to}?ok=1")  # expect: http_input
