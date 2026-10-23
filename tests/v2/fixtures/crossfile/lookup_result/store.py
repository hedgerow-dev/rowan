MODELS = []


def normalize(s):
    return s.strip().lower()


def get_model(name):
    for m in MODELS:
        if m.name == name:
            return m
    return None


def model_path(name):
    return "/models/" + name
