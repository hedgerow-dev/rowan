from fakevulnpkg._internal import Constructor

__all__ = ["Loader", "load"]


def load(text):
    return _prepare(text)


def dump(text):
    # public name, but not in __all__
    return _prepare(text)


def _prepare(text):
    return Constructor().construct(text)


class Loader:
    def run(self, text):
        return load(text)

    def _hidden(self, text):
        return load(text)
