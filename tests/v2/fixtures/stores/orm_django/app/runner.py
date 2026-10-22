import os

from .models import Export


def run_pending():
    for export in Export.objects.filter(done=False):
        os.system("soffice --convert-to pdf " + export.filename)  # expect: store


def announce(pk):
    export = Export.objects.get(pk=pk)
    os.system("notify-send " + export.title)  # expect: store
