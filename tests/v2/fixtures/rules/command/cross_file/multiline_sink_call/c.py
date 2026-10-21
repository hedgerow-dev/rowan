import subprocess


def run_it(cmd):
    subprocess.run(
        cmd,  # expect: http_input
        shell=True,
    )
