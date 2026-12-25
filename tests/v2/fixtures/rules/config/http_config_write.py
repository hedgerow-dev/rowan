"""Admin and setup endpoints that let the request pick which setting is written."""

import os

from flask import Flask, request

app = Flask(__name__)


class Settings:
    debug = False


settings = Settings()


@app.route("/admin/env", methods=["POST"])
def set_env():
    body = request.get_json()
    os.environ[body["name"]] = body["value"]  # expect: http_input
    return "ok"


@app.route("/admin/env/bulk", methods=["POST"])
def set_env_bulk():
    os.environ.update(request.get_json())  # expect: http_input
    return "ok"


@app.route("/admin/config", methods=["POST"])
def set_config():
    app.config.update(request.get_json())  # expect: http_input
    return "ok"


@app.route("/admin/config/key", methods=["PUT"])
def set_config_key():
    app.config[request.args["key"]] = request.data.decode()  # expect: http_input
    return "ok"


@app.route("/admin/settings", methods=["POST"])
def set_setting():
    name = request.form["name"]
    setattr(settings, name, request.form["value"])  # expect: http_input
    return "ok"


def django_bulk_env(request):
    os.environ.update(request.POST.dict())  # expect: http_input


def django_loop_settings(request):
    for name, value in request.POST.dict().items():
        setattr(settings, name, value)  # expect: http_input


@app.route("/admin/env/model", methods=["POST"])
def set_env_from_model():
    from .schemas import EnvChange

    change = EnvChange(**request.get_json()).model_dump()
    os.environ[change["name"]] = change["value"]  # expect: http_input
    return "ok"


@app.route("/admin/db-setting", methods=["POST"])
def set_db_setting():
    from .models import AppSetting

    body = request.get_json()
    AppSetting.objects.update_or_create(key=body["key"], value=body["value"])  # expect: http_input
    return "ok"
