from fastapi import FastAPI
from PIL import Image

app = FastAPI()


@app.get("/img")
def read_img(path: str):
    return str(Image.open(path).size)  # expect: http_input
