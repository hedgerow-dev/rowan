"""FastAPI parameters declared with Annotated, Optional, Union or `| None` are
still client-supplied strings (#42)."""

import os
from typing import Annotated, List, Optional, Union

from fastapi import Body, Cookie, FastAPI, Form, Header, Path, Query

app = FastAPI()


@app.get("/ping")
def ping(host: Annotated[str, Query()]):
    os.system("ping -c 1 " + host)  # expect: http_input


@app.get("/logs/{name}")
async def logs(name: Annotated[str, Path()]):
    os.system("tail /var/log/" + name)  # expect: http_input


@app.get("/trace")
def trace(x_trace: Annotated[str, Header()]):
    os.system("echo " + x_trace)  # expect: http_input


@app.post("/run")
def run(cmd: Annotated[str, Body(embed=True)]):
    os.system(cmd)  # expect: http_input


@app.post("/convert")
async def convert(fmt: Annotated[str, Form()]):
    os.system("convert in.png out." + fmt)  # expect: http_input


@app.get("/theme")
def theme(session: Annotated[str, Cookie()]):
    os.system("echo " + session)  # expect: http_input


@app.get("/dig")
def dig(domain: Union[str, None] = None):
    os.system("dig " + domain)  # expect: http_input


@app.get("/whois")
def whois(domain: Optional[Annotated[str, Query()]] = None):
    os.system("whois " + domain)  # expect: http_input


@app.get("/nslookup")
def nslookup(domain: Annotated[str | None, Query()] = None):
    os.system("nslookup " + domain)  # expect: http_input


@app.get("/host")
def host(domain: str | None = None):
    os.system("host " + domain)  # expect: http_input


@app.get("/tar")
def tar(files: Annotated[List[str], Query()]):
    os.system("tar czf out.tgz " + " ".join(files))  # expect: http_input


@app.post("/echo")
def echo(raw: Annotated[bytes, Body()]):
    os.system(b"echo " + raw)  # expect: http_input
