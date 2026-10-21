from django.db.models.expressions import RawSQL
from django.http import JsonResponse

from shop.models import Product


def search(request):
    term = request.GET.get("q", "")
    products = Product.objects.raw("SELECT * FROM shop_product WHERE name LIKE '%%%s%%'" % term)  # expect: http_input
    return JsonResponse({"ids": [p.id for p in products]})


def ranked(request):
    weight = request.GET["weight"]
    qs = Product.objects.annotate(score=RawSQL("price * " + weight, []))  # expect: http_input
    return JsonResponse({"ids": list(qs.values_list("id", flat=True))})


def filtered(request):
    color = request.POST["color"]
    qs = Product.objects.extra(where=[f"color = '{color}'"])  # expect: http_input
    return JsonResponse({"ids": list(qs.values_list("id", flat=True))})
