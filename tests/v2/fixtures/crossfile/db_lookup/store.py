import os
import pickle
import sqlite3

from sqlalchemy import create_engine, select, text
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


async def rerun_by_id(job_id):
    async with session_scope() as session:
        job = (await session.exec(select(Job).where(Job.id == job_id))).first()
        run_command(job)


def announce_by_id(job_id):
    with Session(engine) as session:
        job = session.get(Job, job_id)
    shout(job, job_id)


def run_command(job):
    os.system(job.command)


def shout(job, key):
    os.system("echo " + key + job.title)  # expect: http_input


class JobDb:
    """The repo's own wrapper: its query method builds SQL from the name."""

    def __init__(self):
        self.conn = sqlite3.connect("jobs.db")

    def query(self, name):
        return self.conn.execute("SELECT * FROM jobs WHERE name = '" + name + "'")  # expect: http_input


def run_filtered(owner):
    # Not a lookup: the SQL text is built from the caller's value inside the read.
    with Session(engine) as session:
        return session.execute(owner_clause(select(Job), owner)).all()


def owner_clause(query, owner):
    return query.where(text("owner = '" + owner + "'"))  # expect: http_input


class JobCache:
    def __init__(self):
        self._cache = {}

    def load(self, key):
        item = self._cache.get(key)
        return pickle.loads(item["value"])

    def load_or_key(self, key):
        return pickle.loads(self._cache.get(key, key))  # expect: http_input

    def touch(self, key):
        # Reading the entry leaves the key itself the caller's.
        self._cache.get(key)
        os.system("touch " + key)  # expect: http_input
