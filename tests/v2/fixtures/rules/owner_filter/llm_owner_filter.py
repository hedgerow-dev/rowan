import json

from openai import OpenAI
from sqlalchemy import select


def pick_owner_and_query(db, Experiment, prompt: str):
    client = OpenAI()
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": prompt}],
    )
    picked = json.loads(resp.choices[0].message.content)
    a = db.query(Experiment).filter_by(owner_id=picked["owner_id"]).all()  # expect: llm_output
    b = db.execute(select(Experiment).where(Experiment.owner_id == picked["owner_id"])).all()  # expect: llm_output
    c = Experiment.objects.filter(owner_id=picked["owner_id"])  # expect: llm_output
    return a, b, c
