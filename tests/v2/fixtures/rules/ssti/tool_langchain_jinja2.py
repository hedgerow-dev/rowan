"""Report tools that let the model supply the template layout."""

import tornado.template
from jinja2 import Environment
from langchain_core.tools import tool

env = Environment()


@tool
def render_report(layout: str, title: str) -> str:
    """Render a report with the given Jinja layout."""
    return env.from_string(layout).render(title=title)  # expect: tool_param


@tool
def render_tornado(source: str) -> str:
    """Render a Tornado template."""
    return tornado.template.Template(source).generate().decode()  # expect: tool_param
