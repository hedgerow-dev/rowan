# registry_dispatch with only a JSON loader registered: the table reaches no sink.
import io
import json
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
    return json.load(stream)


def load(data: bytes, fmt: str) -> Any:
    return LOADERS.get(fmt, load_native)(io.BytesIO(data))
