import subprocess

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "Run a shell command on the build host.",
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    }
]


def run_shell(command: str) -> str:
    return subprocess.check_output(command, shell=True, text=True)  # expect: http_input
