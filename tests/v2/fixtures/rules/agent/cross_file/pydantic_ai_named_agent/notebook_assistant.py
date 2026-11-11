from pydantic_ai import Agent

notebook_agent = Agent("openai:gpt-4o", system_prompt="Help the user with their notebook.")


@notebook_agent.tool_plain
def run_python(code: str) -> str:
    """Run a snippet of Python and return what it printed."""
    exec(code)  # expect: http_input
    return "done"
