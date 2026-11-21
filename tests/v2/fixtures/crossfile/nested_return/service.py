from client import read_query


def plan():
    q = read_query()
    return {"command": q, "rounds": 1}
