import urllib.request

from django.http import HttpResponse


def avatar(request):
    src = request.GET["src"]
    with urllib.request.urlopen(src, timeout=5) as resp:  # expect: http_input
        return HttpResponse(resp.read(), content_type="image/png")


def ping(request):
    target = request.POST["target"]
    req = urllib.request.Request(target, headers={"User-Agent": "pinger"})  # expect: http_input
    urllib.request.urlopen(req, timeout=5)
    return HttpResponse("ok")
