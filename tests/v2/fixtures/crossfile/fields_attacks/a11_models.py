class Base11:
    def __init__(self, handle, timeout):
        self.handle = handle
        self.timeout = timeout


class Smart11(Base11):
    @property
    def endpoint(self):
        return "http://" + self.handle
