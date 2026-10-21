import subprocess

from langchain_core.tools import BaseTool


class GitLogTool(BaseTool):
    name: str = "git_log"
    description: str = "Show git history matching a query."

    def _run(self, query: str) -> str:
        script = "git log --oneline | grep " + query
        return subprocess.check_output(["bash", "-c", script], text=True)  # expect: tool_param
