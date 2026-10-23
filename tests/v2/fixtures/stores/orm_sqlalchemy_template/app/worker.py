"""The mail worker loads stored bodies and compiles them with plain Jinja."""

from jinja2 import Environment
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import EmailTemplate

ENV = Environment()


def send_all(session: Session, context: dict):
    for tpl in session.scalars(select(EmailTemplate)):
        html = ENV.from_string(tpl.body).render(**context)  # expect: store
        print(html)
