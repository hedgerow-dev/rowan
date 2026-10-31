import os
import redis

client = redis.from_url("redis://localhost:6379/0")


def process_pending():
    # Only the untainted key ("pending:cmd") reaches the shell; "pending:label" does not.
    cmd = client.get("pending:cmd")
    os.system(f"run-job {cmd}")
