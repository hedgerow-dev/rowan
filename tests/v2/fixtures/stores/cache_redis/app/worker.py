import os
import redis

client = redis.from_url("redis://localhost:6379/0")


def process_pending():
    cmd = client.get("pending:cmd")
    os.system(f"run-job {cmd}")  # expect: store
