import runpy

from langchain_core.tools import BaseTool


class ScriptTool(BaseTool):
    name: str = "run_script"
    description: str = "Run a maintenance script by path or module name."

    def _run(self, target: str) -> str:
        if target.endswith(".py"):
            result = runpy.run_path(target)  # expect: tool_param
        else:
            result = runpy.run_module(target, run_name="__main__")  # expect: tool_param
        return str(result.get("status"))
