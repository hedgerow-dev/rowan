import io
import marshal

import joblib
from fastapi import FastAPI, Request, UploadFile

app = FastAPI()


@app.post("/predict")
async def predict(model: UploadFile, features: str):
    data = await model.read()
    clf = joblib.load(io.BytesIO(data))  # expect: http_input
    return {"prediction": clf.predict([[float(x) for x in features.split(",")]]).tolist()}


@app.post("/bytecode")
async def run_bytecode(request: Request):
    body = await request.body()
    code = marshal.loads(body)  # expect: http_input
    return {"name": code.co_name}
