import subprocess

from fastapi import FastAPI, Request

app = FastAPI()


@app.get("/grep")
def grep(pattern: str):
    out = subprocess.run(
        "grep -r " + pattern + " /srv/logs",  # expect: http_input
        shell=True,
        capture_output=True,
    )
    return out.stdout


@app.post("/run")
async def run(request: Request):
    body = await request.json()
    subprocess.check_output(body["cmd"], shell=True)  # expect: http_input
