"""Exception details sent to the client (docs/v2/data-exposure.md,
py-error-exposure)."""

import traceback

from django.http import JsonResponse
from fastapi import APIRouter, HTTPException
from flask import Flask, jsonify

app = Flask(__name__)
router = APIRouter()


def charge(order_id: str) -> dict:
    return {"order": order_id}


@app.route("/orders/<order_id>/pay", methods=["POST"])
def pay(order_id):
    try:
        return jsonify(charge(order_id))
    except Exception as e:
        return jsonify({"error": str(e)}), 500  # expect: exception


@app.route("/report")
def report():
    try:
        return jsonify(charge("all"))
    except Exception:
        return traceback.format_exc(), 500  # expect: exception


@router.post("/refund/{order_id}")
async def refund(order_id: str) -> dict:
    try:
        return charge(order_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"refund failed: {exc}")  # expect: exception


@router.get("/status")
async def status() -> dict:
    try:
        return charge("status")
    except BaseException as err:
        return {"ok": False, "error": repr(err)}  # expect: exception


def django_view(request):
    try:
        return JsonResponse(charge(request.GET["id"]))
    except Exception as e:
        return JsonResponse({"detail": e.args}, status=500)  # expect: exception


class ErrorResponse(dict):
    pass


@router.get("/sync")
async def sync() -> dict:
    try:
        return charge("sync")
    except Exception as e:
        return ErrorResponse(message=str(e))  # expect: exception
