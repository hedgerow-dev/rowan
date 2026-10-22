import sqlite3
from enum import Enum

from fastapi import BackgroundTasks, Depends, FastAPI, Query, Request, Security
from fastapi.security import SecurityScopes
from pydantic import BaseModel
from sqlalchemy.orm import Session

app = FastAPI()
db = sqlite3.connect("app.db")


class Item(BaseModel):
    id: int
    quantity: int


class Account(BaseModel):
    name: str


def current_account() -> Account:
    return Account(name="admin")


def get_session() -> Session: ...


@app.post("/items")
def restock(item: Item):
    db.execute(f"UPDATE items SET qty = qty + {item.quantity} WHERE id = {item.id}")


@app.get("/me")
def me(
    request: Request,
    tasks: BackgroundTasks,
    scopes: SecurityScopes,
    account: Account = Depends(current_account),
    admin: Account = Security(current_account, scopes=["admin"]),
    session: Session = Depends(get_session),
):
    db.execute(f"SELECT * FROM audit WHERE account = '{account.name}' OR account = '{admin.name}'")


@app.delete("/me")
async def leave(account: Account = Depends(current_account)):
    db.execute(f"DELETE FROM accounts WHERE name = '{account.name}'")


class Theme(str, Enum):
    light = "light"
    dark = "dark"


@app.get("/logo")
def logo(theme: Theme = Query(Theme.light)):
    db.execute(f"SELECT path FROM logos WHERE theme = '{theme.value}'")
