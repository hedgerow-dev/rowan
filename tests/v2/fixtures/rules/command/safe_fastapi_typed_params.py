"""FastAPI parameters FastAPI has already converted to a number, flag, UUID or
one of fixed literals, and injected dependencies, are not string sources."""

import os
from typing import Annotated, Literal, Optional
from uuid import UUID

from fastapi import Depends, FastAPI, Path, Query

app = FastAPI()


def current_user() -> str:
    return "admin"


@app.get("/count")
def count(n: int, verbose: bool = False):
    os.system(f"seq {n} {int(verbose)}")


@app.get("/limit")
def limit(n: Annotated[int, Query(ge=1)], m: Optional[int] = None):
    os.system(f"head -n {n} {m} /srv/log")


@app.get("/mode")
def mode(level: Literal["debug", "info"], other: Annotated[Literal["a", "b"], Query()] = "a"):
    os.system("set-level " + level + other)


@app.get("/jobs/{job_id}")
def job(job_id: UUID, run_id: Annotated[UUID, Path()]):
    os.system(f"show-job {job_id} {run_id}")


@app.get("/me")
def me(user: Annotated[str, Depends(current_user)]):
    os.system("finger " + user)
