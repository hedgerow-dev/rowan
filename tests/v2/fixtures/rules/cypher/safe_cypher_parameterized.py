"""Parameterized Cypher queries and unrelated subprocess.run in a Neo4j file."""

import subprocess

from falkordb import FalkorDB
from flask import Flask, request
from neo4j import GraphDatabase

app = Flask(__name__)


class FakeRunner:
    def run(self, cmd: str) -> str:
        return cmd


@app.post("/graph/safe")
def get_node_safe(es):
    node_id = request.args["id"]
    graph = FalkorDB().select_graph("kg")
    graph.query("MATCH (n {id: $id}) RETURN n", params={"id": node_id})
    limit = int(node_id)
    graph.query(f"MATCH (n) RETURN n LIMIT {limit}")
    driver = GraphDatabase.driver("bolt://localhost:7687")
    with driver.session() as session:
        session.run("MATCH (n {id: $id}) RETURN n", id=node_id)
    driver.execute_query("MATCH (n {id: $id}) RETURN n", parameters_={"id": node_id})
    subprocess.run(["ls", node_id], check=False)
    FakeRunner().run(f"echo {node_id}")
    es.query(node_id)
    return "ok"
