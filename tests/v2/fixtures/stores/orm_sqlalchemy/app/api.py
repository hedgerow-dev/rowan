from flask import Flask, request
from sqlalchemy.orm import Session

from app.models import Probe

app = Flask(__name__)


@app.post("/probes")
def add_probe(session: Session):
    probe = Probe(host=request.json["host"], label="new")
    session.add(probe)
    session.commit()
    return {"id": probe.id}
