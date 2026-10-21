"""SQLAlchemy constructs and task executors are not raw query strings."""

from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session

from app.models import User

app = FastAPI()
engine = create_engine("postgresql://localhost/app")
executor = ThreadPoolExecutor()


@app.get("/users")
def find(email: str):
    with Session(engine) as session:
        return session.execute(select(User).where(User.email == email)).scalars().all()


@app.post("/users/rename")
def rename(old: str, new: str):
    with Session(engine) as session:
        session.execute(update(User).where(User.name == old).values(name=new))
        session.commit()


@app.get("/users/recent")
def recent(team: str):
    stmt = select(User).where(User.team == team).order_by(User.created_at.desc()).limit(20)
    with Session(engine) as session:
        return session.execute(stmt).scalars().all()


class Job:
    def execute(self, payload):
        return payload


@app.post("/jobs")
def run_job(payload: str):
    job = Job()
    return job.execute(payload)
