from shell import run_shell


class Service:
    def execute(self, command):
        return run_shell(command, timeout=5)
