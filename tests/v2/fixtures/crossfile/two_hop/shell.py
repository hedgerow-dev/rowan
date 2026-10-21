import subprocess


def run_shell(cmd, timeout):
    return subprocess.check_output(cmd, shell=True, timeout=timeout)  # expect: tool_param
