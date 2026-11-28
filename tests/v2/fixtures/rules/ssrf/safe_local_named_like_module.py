"""A local or a captured name called `requests`, bound only to a Queue, in a file that
never imports requests: `requests.put(...)` queues an item, it sends no request."""

from queue import Queue

from flask import Flask, request

app = Flask(__name__)


@app.route("/queue")
def queue_url():
    requests: Queue[str] = Queue()
    requests.put(request.args["url"])
    return str(requests.qsize())


@app.route("/captured")
def captured():
    requests = Queue()

    def push():
        requests.put(request.args["url"])

    push()
    return "queued"
