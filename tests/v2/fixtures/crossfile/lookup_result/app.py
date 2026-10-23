from flask import request

from files import open_model, read_file
from store import get_model, model_path, normalize


def load():
    # normalize() hands the name back. get_model() looks a model up by that name and
    # returns the stored record, so the path open_model() gets is the store's;
    # model_path() builds its path from the name, so read_file() gets the caller's.
    name = normalize(request.args.get("model"))
    model = get_model(name)
    open_model(model.path)
    read_file(model_path(name))


def open_here():
    # The same lookup with the sink in this function.
    name = normalize(request.args.get("model"))
    model = get_model(name)
    return open(model.path)
