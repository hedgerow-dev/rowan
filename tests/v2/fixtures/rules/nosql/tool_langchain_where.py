"""A tool that lets the model pass a JavaScript condition to MongoDB."""

from langchain_core.tools import tool
from pymongo import MongoClient

db = MongoClient().app


@tool
def find_orders(condition: str) -> str:
    """Find orders matching a JavaScript condition on `this`."""
    return str(list(db.orders.find({"$where": condition})))  # expect: tool_param
