import sqlite3

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from models import Job, session_scope

engine = create_engine("sqlite:///jobs.db")


def get_job(job_id):
    with Session(engine) as session:
        return session.get(Job, job_id)


def get_job_by_name(name):
    with Session(engine) as session:
        return session.execute(select(Job).where(Job.name == name)).scalar_one()


def find_owner(name):
    conn = sqlite3.connect("jobs.db")
    cur = conn.cursor()
    cur.execute("SELECT owner FROM jobs WHERE name = ?", (name,))
    return cur.fetchone()


def job_label(job_id):
    with Session(engine) as session:
        job = session.get(Job, job_id)
    return f"{job_id}: {job.title}"


async def get_by_owner(owner):
    async with session_scope() as session:
        stmt = select(Job).where(Job.owner == owner)
        result = await session.exec(stmt)
        return result.first()
