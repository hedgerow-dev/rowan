import subprocess


class Safe:
    def run(self, cmd):
        return cmd


class Shell:
    def run(self, cmd):
        subprocess.run(cmd, shell=True)


def handler(runner: Safe | Shell, q):
    runner.run(q)
