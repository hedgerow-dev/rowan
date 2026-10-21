"""A remote-code loader: the repo id comes from config, and the downloaded
script is run. Whoever controls that repo controls the code. (Reading the
script with open() and exec'ing it is the same bug, but the open() would also
match the path-traversal class, which shares this source.)"""

import os
import runpy

from huggingface_hub import hf_hub_download, snapshot_download


def load_custom_pipeline(repo_id: str) -> dict:
    script = hf_hub_download(repo_id=repo_id, filename="pipeline.py")
    return runpy.run_path(script)  # expect: file


def load_hooks() -> dict:
    local = snapshot_download(os.environ["HOOKS_REPO"])
    return runpy.run_path(os.path.join(local, "hooks.py"), run_name="hooks")  # expect: file
