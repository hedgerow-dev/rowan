import pickle
import shelve

import joblib
import torch
from flask import Flask, request
from huggingface_hub import hf_hub_download

app = Flask(__name__)

with open("models/classifier.pkl", "rb") as fh:
    CLASSIFIER = pickle.load(fh)

VECTORIZER = joblib.load("models/vectorizer.joblib")
MODEL_REPO = "acme/sentiment-v2"


@app.route("/predict")
def predict():
    text = request.args["text"]
    state = torch.load(hf_hub_download(repo_id=MODEL_REPO, filename="head.pt"))
    with shelve.open("/srv/cache/predictions") as db:
        db[text] = CLASSIFIER.predict(VECTORIZER.transform([text]))[0]
    return {"label": db[text], "head": len(state)}
