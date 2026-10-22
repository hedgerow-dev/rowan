from flask import Flask, request
from sqlalchemy.orm import Session

from app.models import Probe

DEFAULT_HOST = "monitor.internal"
app = Flask(__name__)


@app.post("/probes")
def add_probe(session: Session):
    # The caller names the probe; the host comes from configuration.
    probe = Probe(host=DEFAULT_HOST, label=request.json["label"])
    session.add(probe)
    session.commit()
    return {"id": probe.id}
