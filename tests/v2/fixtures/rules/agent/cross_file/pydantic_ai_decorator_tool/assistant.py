from pydantic_ai import Agent

agent = Agent("openai:gpt-4o", system_prompt="Help the user with their notebook.")


@agent.tool_plain
def run_python(code: str) -> str:
    """Run a snippet of Python and return what it printed."""
    exec(code)  # expect: http_input
    return "done"
