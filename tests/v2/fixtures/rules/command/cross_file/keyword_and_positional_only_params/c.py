import subprocess


def run_kw(*, cmd):
    subprocess.run(cmd, shell=True)  # expect: http_input


def run_pos(cmd, /):
    subprocess.run(cmd, shell=True)  # expect: http_input
