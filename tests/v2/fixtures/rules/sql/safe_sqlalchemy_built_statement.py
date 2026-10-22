"""SQLAlchemy statements built over several statements are still parameterized."""

from fastapi import FastAPI
from sqlalchemy import delete, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.models import Job, User

app = FastAPI()
session = Session()
async_session = AsyncSession()


@app.get("/jobs")
def list_jobs(status: str, owner: str):
    stmt = select(Job).where(Job.owner == owner)
    if status:
        stmt = stmt.where(Job.status == status)
    stmt = stmt.order_by(Job.created_at.desc()).limit(50)
    return session.execute(stmt).scalars().all()


@app.post("/users")
def add_user(name: str):
    stmt = insert(User).values(name=name)
    session.execute(stmt)


@app.post("/users/upsert")
async def upsert_user(name: str, email: str):
    stmt = pg_insert(User).values(name=name, email=email)
    stmt = stmt.on_conflict_do_update(index_elements=[User.email], set_={"name": name})
    await async_session.execute(stmt)


@app.post("/users/rename")
def rename_user(old: str, new: str):
    stmt = update(User).where(User.name == old)
    stmt = stmt.values(name=new)
    session.execute(stmt)


@app.delete("/users")
def drop_user(name: str):
    stmt = delete(User)
    stmt = stmt.where(User.name == name)
    session.execute(stmt)


def apply_filters(query, name: str, team: str):
    query = query.where(User.name == name)
    if team:
        query = query.filter(User.team == team).order_by(User.created_at)
    return query.limit(20)


@app.get("/users/search")
def search_users(name: str, team: str):
    query = apply_filters(select(User), name, team)
    return session.execute(query).scalars().all()
