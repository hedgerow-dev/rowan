# A typing.Protocol and an implementation that does not name it as a base, as crewai's
# LanceDBStorage implements its StorageBackend protocol.
import subprocess
from typing import Protocol


class Runner(Protocol):
    def run(self, cmd: str) -> bytes: ...

    def close(self) -> None: ...


class ShellRunner:
    def run(self, cmd: str) -> bytes:
        return subprocess.check_output(cmd, shell=True)  # expect: http_input

    def close(self) -> None:
        pass


class LoggedShellRunner(ShellRunner):
    def close(self) -> None:
        print("closed")
