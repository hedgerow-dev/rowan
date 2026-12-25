from flask import Flask, request
from jinja2 import Environment
from jinja2.sandbox import SandboxedEnvironment

app = Flask(__name__)


class PromptService:
    def __init__(self):
        self._jinja_env = Environment()

    def render_from_init(self, tmpl: str) -> str:
        return self._jinja_env.from_string(tmpl).render()  # expect: http_input


class ClassBodyService:
    env = Environment()

    def render_from_cls(self, tmpl: str) -> str:
        return self.env.from_string(tmpl).render()  # expect: http_input


class SubPromptService(PromptService):
    def render_inherited(self, tmpl: str) -> str:
        return self._jinja_env.from_string(tmpl).render()  # expect: http_input


class SafeSandboxedService:
    def __init__(self):
        self._jinja_env = SandboxedEnvironment()

    def render_safe(self, tmpl: str) -> str:
        return self._jinja_env.from_string(tmpl).render()


class SafeOverrideService(PromptService):
    def __init__(self):
        self._jinja_env = SandboxedEnvironment()

    def render_safe(self, tmpl: str) -> str:
        return self._jinja_env.from_string(tmpl).render()


class SubWithTeardown(PromptService):
    def teardown(self) -> None:
        self._jinja_env = None

    def render_after_reset(self, tmpl: str) -> str:
        return self._jinja_env.from_string(tmpl).render()  # expect: http_input


@app.post("/render")
def render_route():
    tmpl = request.form["template"]
    PromptService().render_from_init(tmpl)
    ClassBodyService().render_from_cls(tmpl)
    SubPromptService().render_inherited(tmpl)
    SubWithTeardown().render_after_reset(tmpl)
    SafeSandboxedService().render_safe(tmpl)
    SafeOverrideService().render_safe(tmpl)
    return "ok"
