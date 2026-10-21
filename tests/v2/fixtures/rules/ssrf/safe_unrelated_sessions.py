"""Objects with get/delete methods that are not HTTP clients."""

import redis
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.models import Note

app = FastAPI()
engine = create_engine("postgresql://localhost/app")
cache = redis.Redis()


@app.delete("/notes")
def delete_note(title: str):
    with Session(engine) as session:
        note = Note(title=title)
        session.delete(note)
        session.commit()
    cache.delete(title)
    return cache.get(title)
