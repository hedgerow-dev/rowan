import subprocess
from typing import Protocol


class Runner(Protocol):
    def run(self, cmd: str) -> bytes: ...

    def close(self) -> None: ...


class Partial:
    """Has run but not close: not a Runner."""

    def run(self, cmd: str) -> bytes:
        return subprocess.check_output(cmd, shell=True)


class Step(Protocol):
    def execute(self, value: str) -> str: ...


class Unrelated:
    """One method name in common with a one-method protocol is no implementation."""

    def execute(self, value: str) -> str:
        return subprocess.check_output(value, shell=True).decode()
