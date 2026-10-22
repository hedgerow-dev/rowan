class Job:
    id: str
    name: str
    command: str
    title: str


def session_scope():
    raise NotImplementedError
