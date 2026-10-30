import os


def run_cmd(cmd):
    os.system(cmd)  # expect: http_input


class Runner:
    def go(self, cmd):
        os.system(cmd)  # expect: http_input
