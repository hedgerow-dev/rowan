import requests

# Hand-rolled function calling: the schema names the method and a dispatcher
# calls it by name with the model's arguments.
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "fetch_url",
            "description": "Fetch a web page.",
            "parameters": {"type": "object", "properties": {"url": {"type": "string"}}},
        },
    },
    {
        "name": "read_status",
        "description": "Check a status page.",
        "input_schema": {"type": "object", "properties": {"host": {"type": "string"}}},
    },
]


class Tools:
    def call(self, name, args):
        return getattr(self, name)(**args)

    def fetch_url(self, url: str) -> str:
        return requests.get(url, timeout=5).text  # expect: tool_param

    def read_status(self, host: str) -> str:
        return requests.get("https://" + host + "/status", timeout=5).text  # expect: tool_param

    def helper(self, url: str) -> str:
        return requests.get(url, timeout=5).text
