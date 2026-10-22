import os

from fastapi import FastAPI

from store import find_owner, get_by_owner, get_job, get_job_by_name, job_label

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
