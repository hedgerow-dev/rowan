import psycopg
import psycopg2.sql
from fastapi import FastAPI

app = FastAPI()


@app.get("/rows")
def get_rows(table: str):
    return psycopg.sql.SQL(f"SELECT * FROM {table}")  # expect: http_input


@app.get("/rows2")
def get_rows2(table: str):
    return psycopg2.sql.SQL(f"SELECT * FROM {table}")  # expect: http_input
