from flask import request

import app as api


@api.app.route("/admin/config", methods=["POST"])
def configure():
    for key, value in request.get_json().items():
        setattr(api, key, value)
    return "ok"
