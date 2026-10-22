from fastapi import FastAPI

from app.kb import notes

app = FastAPI()


@app.post("/notes")
def add_note(note_id: str, text: str):
    notes.add(ids=[note_id], documents=[text])
    return {"ok": True}
