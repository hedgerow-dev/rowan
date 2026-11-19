import subprocess

from service import plan


def run():
    result = plan()
    return subprocess.check_output(result.get("command"), shell=True)  # expect: http_input
