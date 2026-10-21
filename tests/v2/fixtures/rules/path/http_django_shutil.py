import shutil

from django.http import HttpResponse


def duplicate(request):
    src = request.POST["source"]
    shutil.copy(src, "/srv/backups/")  # expect: http_input
    return HttpResponse("copied")


def publish(request):
    target = request.GET["target"]
    shutil.move("/srv/staging/site", "/srv/www/" + target)  # expect: http_input
    return HttpResponse("published")
