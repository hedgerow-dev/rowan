from dataclasses import dataclass

from pydantic import BaseModel, model_validator


class Config(BaseModel):
    handle: str = ""
    endpoint: str = ""
    mirrors: list[str] = []

    @property
    def url(self):
        return "https://" + self.handle

    @model_validator(mode="before")
    @classmethod
    def default_handle(cls, values):
        if not values.get("handle"):
            values["handle"] = "default"
        return values


@dataclass
class Target:
    name: str
    address: str = "https://fixed.example/"


class Mixed:
    def __init__(self, handle, endpoint=""):
        self.handle = handle
        self.endpoint = endpoint or handle
