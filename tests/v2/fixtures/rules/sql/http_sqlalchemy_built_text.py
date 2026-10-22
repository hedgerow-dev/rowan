"""Raw SQL text inside a statement built one step at a time is still found."""

from fastapi import FastAPI
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import Job

app = FastAPI()
session = Session()


@app.get("/jobs")
def search_jobs(status: str, where: str):
    stmt = select(Job).where(Job.status == status)
    stmt = stmt.where(text(f"owner = '{where}'"))  # expect: http_input
    return session.execute(stmt).scalars().all()


@app.get("/jobs/owner")
def jobs_by_owner(where: str):
    return session.execute(select(Job).where(text(f"owner = '{where}'"))).all()  # expect: http_input


def apply_owner(query, owner: str):
    return query.where(text("owner = '" + owner + "'"))  # expect: http_input


@app.get("/jobs/mine")
def my_jobs(owner: str):
    return session.execute(apply_owner(select(Job), owner)).all()


@app.get("/jobs/hinted")
def hinted_jobs(hint: str):
    # prefix_with pastes its argument into the SQL as written.
    stmt = select(Job)
    stmt = stmt.where(Job.status == "done").prefix_with(hint)
    return session.execute(stmt).all()  # expect: http_input


@app.get("/jobs/raw")
def raw_jobs(status: str):
    q = " AND "
    sql = "SELECT * FROM jobs WHERE " + q.join(["deleted = 0", f"status = '{status}'"])
    return session.execute(sql).all()  # expect: http_input
