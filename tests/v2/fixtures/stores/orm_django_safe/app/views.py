import shlex

from django.http import JsonResponse

from .models import Export


def create_export(request):
    # Quoted for the shell before it is stored.
    export = Export.objects.create(filename=shlex.quote(request.POST["filename"]))
    return JsonResponse({"id": export.pk})
