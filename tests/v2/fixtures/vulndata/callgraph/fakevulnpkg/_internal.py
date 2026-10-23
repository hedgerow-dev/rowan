class Constructor:
    def construct(self, text):
        return eval(text)


def convenience(text):
    # public name in a private module
    return Constructor().construct(text)
