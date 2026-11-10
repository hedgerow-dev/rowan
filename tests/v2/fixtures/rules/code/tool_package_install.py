"""An agent tool that installs whatever package the model asks for."""

import subprocess
import sys

from langchain_core.tools import tool


@tool
def install_package(package: str) -> str:
    """Install a Python package so later code can import it."""
    result = subprocess.run([sys.executable, "-m", "pip", "install", package], capture_output=True, text=True)  # expect: tool_param
    return result.stdout


@tool
def install_packages(packages: list[str]) -> str:
    """Install several Python packages."""
    subprocess.check_call([sys.executable, "-m", "pip", "install"] + packages)  # expect: tool_param
    return "installed"
