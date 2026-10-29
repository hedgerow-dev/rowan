"""Django REST Framework handlers read the client's body from request.data and
the query string from request.query_params (#41)."""

import os

from rest_framework import generics, viewsets
from rest_framework.decorators import action, api_view
from rest_framework.response import Response
from rest_framework.views import APIView


class PingView(APIView):
    def post(self, request, format=None):
        os.system("ping -c 1 " + request.data["host"])  # expect: http_input
        return Response()


class ReportViewSet(viewsets.ModelViewSet):
    def get_queryset(self):
        os.system("report " + self.request.query_params.get("name"))  # expect: http_input
        return []

    @action(detail=True, methods=["post"])
    def export(self, request, pk=None):
        os.system("export " + request.query_params["fmt"])  # expect: http_input
        return Response()


class LogList(generics.ListAPIView):
    def list(self, request):
        os.system("tail " + request.headers["X-Log"])  # expect: http_input
        return Response()


@api_view(["POST"])
def convert(request):
    os.system("convert " + request.data.get("file"))  # expect: http_input
    return Response()
