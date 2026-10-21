from runner import Runner


class Holder:
    def __init__(self, runner: Runner):
        self.runner = runner


class Svc:
    runner: Runner

    def __init__(self):
        self.helper = Runner()
        self.holder = Holder(Runner())

    def setup(self):
        self.late = Runner()

    def go(self, cmd):
        self.helper.run(cmd)

    def go_late(self, cmd):
        self.late.run(cmd)

    def go_classattr(self, cmd):
        self.runner.run(cmd)

    def go_chain(self, cmd):
        self.holder.runner.run(cmd)

    def go_self(self, cmd):
        self.go(cmd)
