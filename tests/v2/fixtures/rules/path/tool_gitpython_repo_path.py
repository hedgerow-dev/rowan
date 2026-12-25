import git
from langchain_core.tools import tool


@tool
def init_repo(repo_path: str) -> str:
    """Initialize a git repository."""
    repo = git.Repo.init(path=repo_path)  # expect: tool_param
    return str(repo.working_dir)


@tool
def open_repo(repo_path: str) -> str:
    """Open a git repository."""
    repo = git.Repo(repo_path)  # expect: tool_param
    return str(repo.working_dir)


@tool
def git_in_dir(repo_path: str) -> str:
    """Run git in a directory."""
    g = git.Git(repo_path)  # expect: tool_param
    return g.status()
