from tracing import log_event


def handler(tool, q):
    target = None
    if q:
        target = tool
    log_event("call", attributes={"target": target.model_dump()})
