import sqlite3
from typing import Optional

from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()
db = sqlite3.connect("app.db")


class User(BaseModel):
    id: int
    name: str


@app.put("/user")
async def put_user(user: User):
    db.execute(f"UPDATE users SET name = '{user.name}' WHERE id = {user.id}")  # expect: http_input


@app.delete("/user")
def delete_user(user: Optional[User] = None):
    db.execute("DELETE FROM users WHERE name = '%s'" % user.name)  # expect: http_input
