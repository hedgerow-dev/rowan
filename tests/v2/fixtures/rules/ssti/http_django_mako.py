"""Django and Mako templates compiled from request text."""

from django.http import HttpResponse
from django.template import Context, Template, engines
from mako.template import Template as MakoTemplate


def django_preview(request):
    tpl = Template(request.POST["body"])  # expect: http_input
    return HttpResponse(tpl.render(Context({"user": request.user})))


def django_engine_preview(request):
    tpl = engines["django"].from_string(request.GET.get("body", ""))  # expect: http_input
    return HttpResponse(tpl.render({}))


def mako_preview(request):
    return HttpResponse(MakoTemplate(text=request.POST["body"]).render())  # expect: http_input

