from fastapi import FastAPI
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

app = FastAPI()
engine = create_engine("postgresql://localhost/app")


@app.get("/orders")
def orders(status: str):
    with Session(engine) as session:
        query = text(f"SELECT * FROM orders WHERE status = '{status}'")  # expect: http_input
        return session.execute(query).all()


@app.delete("/orders")
def purge(customer: str):
    with engine.connect() as conn:
        conn.execute("DELETE FROM orders WHERE customer = '" + customer + "'")  # expect: http_input
