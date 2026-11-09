"""User records sent with a field list, the password write-only, or other models whole."""

from django.contrib.auth.models import User
from django.forms.models import model_to_dict
from django.http import JsonResponse
from rest_framework import serializers as drf

from .models import Invoice


class UserSerializer(drf.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "username", "email"]


class SignupSerializer(drf.ModelSerializer):
    class Meta:
        model = User
        fields = "__all__"
        extra_kwargs = {"password": {"write_only": True}}


class InvoiceSerializer(drf.ModelSerializer):
    class Meta:
        model = Invoice
        fields = "__all__"


def profile(request):
    return JsonResponse(model_to_dict(request.user, fields=["id", "username"]))


def members(request):
    return JsonResponse({"members": list(User.objects.values("id", "username"))})


def invoice(request, pk):
    return JsonResponse(model_to_dict(Invoice.objects.get(pk=pk)))
