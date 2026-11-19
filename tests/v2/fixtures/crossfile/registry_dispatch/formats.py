# Loaders a decorator registers into a module-level dict that starts empty, then
# looked up by a format name: the plugin-registry pattern.
import io
import pickle
from collections.abc import Callable
from typing import Any

LOADERS: dict[str, Callable[[io.BufferedIOBase], Any]] = {}


def loader(fmt: str) -> Callable[[Callable], Callable]:
    def register(fn: Callable) -> Callable:
        LOADERS[fmt] = fn
        return fn

    return register


@loader("native")
def load_native(stream: io.BufferedIOBase) -> Any:
    return pickle.load(stream)  # expect: http_input


def load(data: bytes, fmt: str) -> Any:
    return LOADERS.get(fmt, load_native)(io.BytesIO(data))
