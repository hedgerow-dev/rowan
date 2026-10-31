from flask import Flask, request
import redis

app = Flask(__name__)
cache = redis.Redis(host="localhost", port=6379)


@app.post("/jobs")
def submit_job():
    cache.set("pending:label", request.form["label"])
    cache.set("pending:cmd", "uptime")
    return {"cached": True}
