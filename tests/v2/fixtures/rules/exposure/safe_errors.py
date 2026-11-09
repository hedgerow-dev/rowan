"""Errors logged on the server and answered with a fixed message, and narrow catches
whose message is written for the user."""

import logging
from datetime import date

from fastapi import APIRouter, HTTPException
from flask import Flask, jsonify

app = Flask(__name__)
router = APIRouter()
log = logging.getLogger(__name__)


def charge(order_id: str) -> dict:
    return {"order": order_id}


@app.route("/orders/<order_id>/pay", methods=["POST"])
def pay(order_id):
    try:
        return jsonify(charge(order_id))
    except Exception:
        log.exception("payment failed for %s", order_id)
        return jsonify({"error": "payment failed"}), 500


@router.get("/day")
async def day(when: str) -> dict:
    try:
        return {"day": date.fromisoformat(when).isoformat()}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/check")
async def check() -> dict:
    try:
        charge("check")
    except Exception as e:
        log.error("check failed: %s", e)
        return {"ok": False}
    return {"ok": True}
