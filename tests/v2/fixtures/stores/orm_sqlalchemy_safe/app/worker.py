import subprocess

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Probe


def check_all(session: Session):
    for probe in session.scalars(select(Probe)):
        subprocess.run(f"ping -c 1 {probe.host}", shell=True)
