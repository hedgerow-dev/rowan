import shelve

import numpy as np
from django.http import JsonResponse


def upload_embeddings(request):
    upload = request.FILES["embeddings"]
    arrays = np.load(upload, allow_pickle=True)  # expect: http_input
    return JsonResponse({"keys": list(arrays.keys())})


def open_cache(request):
    name = request.GET["cache"]
    with shelve.open("/srv/cache/" + name) as db:  # expect: http_input
        return JsonResponse({"keys": list(db.keys())})
