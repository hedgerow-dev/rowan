"""User records sent to the client with every field (py-user-record-response)."""

from django.contrib.auth import get_user_model
from django.contrib.auth.models import User
from django.core import serializers
from django.forms.models import model_to_dict
from django.http import JsonResponse
from rest_framework import serializers as drf


class UserSerializer(drf.ModelSerializer):  # expect: check
    class Meta:
        model = User
        fields = "__all__"


class AccountSerializer(drf.ModelSerializer):  # expect: check
    class Meta:
        model = get_user_model()
        fields = "__all__"


def profile(request):
    return JsonResponse(model_to_dict(request.user))  # expect: check


def members(request):
    return JsonResponse({"members": list(User.objects.values())})  # expect: check


def staff(request):
    return JsonResponse(serializers.serialize("json", User.objects.filter(is_staff=True)), safe=False)  # expect: check
