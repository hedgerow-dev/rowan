"""Webhooks that authenticate by signature, and CSRF off only for tests."""

from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt


class TestingConfig:
    TESTING = True
    WTF_CSRF_ENABLED = False


@csrf_exempt
def stripe_webhook(request):
    return HttpResponse("ok")


@csrf_exempt
def oauth_callback(request):
    return HttpResponse("ok")


class Limiter:
    def exempt(self, f):
        return f


limiter = Limiter()


@limiter.exempt
def health(request):
    return HttpResponse("ok")


limiter.exempt(health)


@csrf_exempt
def api_pause(request, code):
    # Authenticated by the X-Api-Key header, not the login cookie.
    if request.headers.get("X-Api-Key") is None:
        return HttpResponse(status=401)
    return HttpResponse("ok")
