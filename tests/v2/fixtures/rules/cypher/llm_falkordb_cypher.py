"""Cypher injection from LLM entity extraction and HTTP input."""

import openai
from falkordb import FalkorDB
from flask import Flask, request
from neo4j import GraphDatabase

app = Flask(__name__)


def ingest_entities(text: str, falkor_db: FalkorDB) -> None:
    resp = openai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": text}],
    )
    entity_id = resp.choices[0].message.content
    graph = falkor_db.select_graph("kg")
    graph.query(f"MATCH (n {{id: '{entity_id}'}}) RETURN n")  # expect: llm_output
    graph.ro_query(f"MATCH (n {{id: '{entity_id}'}}) RETURN n")  # expect: llm_output


@app.post("/graph/node")
def get_node():
    node_id = request.args["id"]
    driver = GraphDatabase.driver("bolt://localhost:7687")
    with driver.session() as session:
        session.run(f"MATCH (n {{id: '{node_id}'}}) RETURN n")  # expect: http_input
    driver.execute_query(f"MATCH (n {{id: '{node_id}'}}) RETURN n")  # expect: http_input
    return "ok"
