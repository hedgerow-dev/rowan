from fastapi import FastAPI

from app.kb import docs

app = FastAPI()


@app.post("/docs")
def add_doc(doc_id: str, text: str):
    docs.add(ids=[doc_id], documents=[text])
    return {"ok": True}
