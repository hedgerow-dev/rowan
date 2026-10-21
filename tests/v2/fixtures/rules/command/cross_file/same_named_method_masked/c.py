import subprocess


class Shell:
    def run(self, cmd):
        subprocess.run(cmd, shell=True)  # expect: http_input


class Safe:
    def run(self, name):
        return len(name)
