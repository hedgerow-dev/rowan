import git
from langchain_core.tools import tool


@tool
def init_fixed_repo(name: str) -> str:
    """Open the fixed repository."""
    repo = git.Repo("/srv/fixed-repo")
    return repo.git.log("-n", "1")
