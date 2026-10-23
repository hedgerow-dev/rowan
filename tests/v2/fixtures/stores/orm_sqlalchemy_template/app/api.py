"""Tenants author their own email bodies; rendering happens later."""

from flask import Flask, request
from sqlalchemy.orm import Session

from app.models import EmailTemplate

app = Flask(__name__)


@app.post("/templates")
def save_template(session: Session):
    tpl = EmailTemplate(name=request.form["name"], body=request.form["body"])
    session.add(tpl)
    session.commit()
    return {"id": tpl.id}
