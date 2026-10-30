import os

from fastapi import FastAPI

from store import (
    JobCache,
    JobDb,
    announce_by_id,
    find_owner,
    get_by_owner,
    get_job,
    get_job_by_name,
    job_label,
    rerun_by_id,
    run_filtered,
)

app = FastAPI()


@app.post("/jobs/{job_id}/run")
def run_job(job_id: str):
    # The row is looked up by the key; its command is the database's, not the caller's.
    job = get_job(job_id)
    os.system(job.command)


@app.post("/jobs/by-name/{name}/run")
def run_named(name: str):
    os.system(get_job_by_name(name).command)


@app.get("/owners/{name}")
def notify_owner(name: str):
    row = find_owner(name)
    os.system("notify " + row[0])


@app.get("/jobs/{job_id}/label")
def echo_label(job_id: str):
    # The label still holds the key itself.
    os.system("echo " + job_label(job_id))  # expect: http_input


@app.post("/jobs/by-owner/{owner}/run")
async def run_for_owner(owner: str):
    job = await get_by_owner(owner)
    os.system(job.command)


@app.post("/jobs/{job_id}/rerun")
async def rerun_job(job_id: str):
    # The row found by the key is handed on, as an argument, to a helper that
    # runs its command: still the database's value, not the caller's.
    await rerun_by_id(job_id)


@app.post("/jobs/{job_id}/announce")
def announce_job(job_id: str):
    # The key itself is handed on: the caller's value.
    announce_by_id(job_id)


@app.get("/jobs/by-name/{name}")
def list_named(name: str):
    db = JobDb()
    return db.query(name).fetchall()


@app.get("/jobs/filtered/{owner}")
def filtered(owner: str):
    return run_filtered(owner)


@app.get("/sessions/{key}")
def load_session(key: str):
    # The cached value is found by the key; it is what was stored, not the caller's.
    return JobCache().load(key)


@app.get("/sessions/{key}/or-key")
def load_or_key(key: str):
    # The key is the default, so a miss hands it back.
    return JobCache().load_or_key(key)


@app.get("/sessions/{key}/touch")
def touch_session(key: str):
    JobCache().touch(key)
