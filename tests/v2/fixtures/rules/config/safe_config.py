"""Settings the code names itself, with only the value from the request, and an
allow-listed name."""

import os

from flask import Flask, request

app = Flask(__name__)
ALLOWED = {"theme": "UI_THEME", "lang": "UI_LANGUAGE"}


class Profile:
    name = ""


@app.route("/admin/smtp", methods=["POST"])
def set_smtp():
    app.config["SMTP_HOST"] = request.form["host"]
    os.environ["SMTP_PORT"] = request.form["port"]
    return "ok"


@app.route("/admin/ui", methods=["POST"])
def set_ui():
    key = ALLOWED.get(request.form["name"])
    if key is None:
        return "unknown", 400
    app.config[key] = request.form["value"]
    return "ok"


@app.route("/profile", methods=["POST"])
def profile():
    p = Profile()
    setattr(p, request.form["field"], request.form["value"])
    return "ok"


def update_user_settings(settings, settings_in):
    for field, value in settings_in.model_dump(exclude_unset=True).items():
        setattr(settings, field, value)


@app.route("/me/settings", methods=["POST"])
def my_settings():
    from .schemas import UserSettings, current_settings

    body = UserSettings(**request.get_json())
    for field, value in body.model_dump().items():
        setattr(current_settings, field, value)
    return "ok"


@app.route("/admin/smtp-env", methods=["POST"])
def set_smtp_env():
    os.environ.update(SMTP_HOST=request.form["host"])
    return "ok"


@app.route("/generate", methods=["POST"])
def generate():
    from .models import pipe

    pipe.config.update(request.get_json())
    pipe.config[request.args["option"]] = True
    return "ok"


def update_from_dump(settings, settings_in):
    data = settings_in.model_dump(exclude_unset=True)
    for field, value in data.items():
        setattr(settings, field, value)


def set_fixed_db_setting(request):
    from .models import AppSetting, User

    AppSetting.objects.update_or_create(key="site_title", value=request.form["value"])
    User.objects.create(name=request.form["name"])
