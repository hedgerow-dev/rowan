import subprocess


def run_it(cmd):
    subprocess.run(cmd, shell=True)  # expect: http_input
