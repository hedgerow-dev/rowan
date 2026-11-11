"""Views and apps with CSRF protection turned off (py-csrf-off)."""

from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from flask import Blueprint, Flask
from flask_login import current_user
from flask_wtf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)
api = Blueprint("api", __name__)
csrf.exempt(api)  # expect: check


class ProductionConfig:
    WTF_CSRF_ENABLED = False  # expect: check


@csrf_exempt  # expect: check
def change_email(request):
    request.user.email = request.POST["email"]
    return HttpResponse("ok")


@method_decorator(csrf_exempt, name="dispatch")  # expect: check
class TransferView(View):
    def post(self, request):
        return HttpResponse(str(request.user.balance))


@csrf.exempt  # expect: check
@app.post("/settings")
def save_settings():
    return str(current_user.id)


def register(extensions, admin_blueprint):
    extensions.csrf.exempt(admin_blueprint)  # expect: check


@extensions.csrf.exempt  # expect: check
@app.post("/profile")
def save_profile():
    return str(current_user.id)

