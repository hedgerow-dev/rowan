"""Native shared libraries downloaded from a variable Hub repo or chosen by a request."""

import ctypes

import torch
import tvm_ffi
from fastapi import FastAPI
from huggingface_hub import HfApi, hf_hub_download

app = FastAPI()


def load_torch_custom_ops(repo_id: str) -> None:
    so_path = hf_hub_download(repo_id=repo_id, filename="build/_ops.so")
    torch.ops.load_library(so_path)  # expect: file


def load_ctypes_from_api(repo_id: str) -> ctypes.CDLL:
    api = HfApi()
    lib_path = api.hf_hub_download(repo_id=repo_id, filename="libcustom.so")
    return ctypes.CDLL(lib_path)  # expect: file


def load_tvm_module(repo_id: str):
    mod_path = hf_hub_download(repo_id=repo_id, filename="kernel.so")
    return tvm_ffi.load_module(mod_path)  # expect: file


@app.post("/ops/cdll")
def load_cdll(lib_path: str):
    ctypes.cdll.LoadLibrary(lib_path)  # expect: http_input
    return "ok"


@app.post("/ops/torch-classes")
def load_torch_classes(lib_path: str):
    torch.classes.load_library(lib_path)  # expect: http_input
    return "ok"
