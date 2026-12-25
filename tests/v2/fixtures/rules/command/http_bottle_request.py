import os

import bottle


def run_query():
    os.system(bottle.request.query.get("cmd"))  # expect: http_input


def run_form():
    os.system(bottle.request.forms.get("cmd"))  # expect: http_input


def run_json():
    os.system(bottle.request.json["cmd"])  # expect: http_input
