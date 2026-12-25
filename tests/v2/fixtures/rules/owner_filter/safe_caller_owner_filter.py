import json

from langchain_core.tools import tool
from openai import OpenAI


def _get_caller():
    return object()


@tool
def safe_search(
    db,
    Experiment,
    obj,
    tag: str,
    status: str,
    username: str,
    user_agent: str,
    member_count: int,
    is_user: bool,
    owner_id: str,
):
    caller = _get_caller()
    a = db.query(Experiment).filter_by(owner_id=caller.id, tag=tag).all()
    b = db.query(Experiment).filter(Experiment.owner_id == caller.id, Experiment.status == status).all()
    c = db.query(Experiment).filter_by(owner_id="system", username=username).all()
    d = db.query(Experiment).filter_by(user_agent=user_agent, member_count=member_count).all()
    e = db.query(Experiment).filter_by(is_user=is_user).all()
    f = db.query(Experiment).filter(obj.owner_id == owner_id).all()
    return a, b, c, d, e, f


def safe_llm_filter(db, Experiment, current_user, prompt: str):
    client = OpenAI()
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": prompt}],
    )
    picked = json.loads(resp.choices[0].message.content)
    cache = {"owner_id": "none"}
    return (
        db.query(Experiment).filter_by(owner_id=current_user.id, tag=picked["tag"]).all(),
        cache.get(picked["owner_id"]),
    )
