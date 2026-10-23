from fakevulnpkg.api import Loader


def far(text):
    return Loader().run(text)


def unrelated(text):
    return len(text)
