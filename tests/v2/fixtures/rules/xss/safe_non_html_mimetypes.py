from fastapi import FastAPI, Response
from flask import Flask
from flask import Response as FlaskResponse
from flask import request

app = Flask(__name__)
api = FastAPI()


@app.get("/txt")
def txt():
    data = request.args["msg"]
    return FlaskResponse(data, mimetype="text/plain")


@api.get("/bin")
def binary(body: str):
    return Response(content=body, media_type="application/octet-stream")
