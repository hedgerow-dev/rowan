import io

import pyarrow.parquet as pq
import soundfile as sf
from flask import Flask, request
from omegaconf import OmegaConf

app = Flask(__name__)


@app.get("/config")
def load_cfg() -> str:
    path = request.args.get("path", "")
    cfg = OmegaConf.load(path)  # expect: http_input
    return str(cfg)


@app.get("/audio")
def load_audio() -> str:
    path = request.args.get("path", "")
    data, _sr = sf.read(path)  # expect: http_input
    return str(len(data))


@app.get("/parquet")
def load_parquet() -> str:
    path = request.args.get("path", "")
    tbl = pq.read_table(path)  # expect: http_input
    return str(tbl.num_rows)


@app.get("/safe-streams")
def safe_streams() -> str:
    raw = request.get_data()
    tbl = pq.read_table(io.BytesIO(raw))
    data, _sr = sf.read(io.BytesIO(raw))
    return str(tbl.num_rows + len(data))
