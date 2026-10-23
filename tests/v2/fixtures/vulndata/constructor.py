"""Constructors for tagged nodes."""


class FullConstructor:
    def find_python_name(self, name, mark, unsafe=False):
        """Find a Python name."""
        if not name:
            raise ValueError(name)
        if not unsafe:
            check(name)
        return name

    def construct_python_object(self, suffix, node):
        # Format: !!python/object:module.name { ... state ... }
        return self.make(suffix)


def load(stream, Loader):
    def inner(x):
        return x.strip()

    return inner(stream)


def full_load(stream):
    return load(stream, None)
