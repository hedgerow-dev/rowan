import os


def archive(request):
    name = request.GET.get("name", "backup")
    os.popen("tar czf /tmp/%s.tgz /srv/data" % name)  # expect: http_input
