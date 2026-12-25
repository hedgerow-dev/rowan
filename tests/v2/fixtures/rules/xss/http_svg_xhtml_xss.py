from fastapi import FastAPI, Response
from flask import Flask
from flask import Response as FlaskResponse
from flask import request

app = Flask(__name__)
api = FastAPI()


@app.get("/svg")
def svg():
    data = request.args["svg"]
    return FlaskResponse(data, mimetype="image/svg+xml")  # expect: http_input


@api.get("/xhtml")
def xhtml(body: str):
    return Response(content=body, media_type="application/xhtml+xml")  # expect: http_input
