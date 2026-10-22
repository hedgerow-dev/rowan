from django.http import JsonResponse

from .models import Export


def create_export(request):
    export = Export.objects.create(filename=request.POST["filename"], title="report")
    return JsonResponse({"id": export.pk})


def rename_export(request, pk):
    export = Export.objects.get(pk=pk)
    export.title = request.POST["title"]
    export.save()
    return JsonResponse({"id": export.pk})
