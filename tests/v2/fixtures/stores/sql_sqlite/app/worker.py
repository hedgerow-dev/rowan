import os
import sqlite3
import subprocess
from dataclasses import dataclass


@dataclass
class Hook:
    id: int
    name: str
    script: str


def run_next_job(conn: sqlite3.Connection) -> None:
    row = conn.execute("SELECT id, command FROM jobs ORDER BY id LIMIT 1").fetchone()
    os.system(row["command"])  # expect: store


def run_hooks(conn: sqlite3.Connection) -> None:
    for row in conn.execute("SELECT * FROM hooks"):
        hook = Hook(**dict(row))
        subprocess.run(hook.script, shell=True)  # expect: store
