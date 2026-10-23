"""FastAPI with Motor. A body field declared as a dict, or the raw JSON, is
an object the client shapes."""

from typing import Any

from fastapi import FastAPI, Request
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel

app = FastAPI()
db = AsyncIOMotorClient().app


class Query(BaseModel):
    owner: str
    where: dict[str, Any]


@app.post("/items/search")
async def search(q: Query):
    return await db.items.find_one({"owner": q.owner, "meta": q.where})  # expect: http_input


@app.post("/items/raw")
async def raw(request: Request):
    body = await request.json()
    return await db.items.find_one(filter=body)  # expect: http_input
