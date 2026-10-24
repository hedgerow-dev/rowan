"""Stored XSS: one request saves a comment, every later view of it gets the
comment back inside HTML, unescaped."""

from flask import Flask, request
from sqlalchemy.orm import Session

from app.models import Comment

app = Flask(__name__)


@app.post("/comments")
def add_comment(session: Session):
    comment = Comment(body=request.form["body"])
    session.add(comment)
    session.commit()
    return {"id": comment.id}


@app.get("/comments/<int:cid>")
def show_comment(cid: int, session: Session):
    comment = session.get(Comment, cid)
    return f"<p>{comment.body}</p>"  # expect: store
