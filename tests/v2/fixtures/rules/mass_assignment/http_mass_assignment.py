import flask

app = flask.Flask(__name__)


class User:
    def __init__(self, **kwargs):
        pass


@app.post("/profile")
def update_profile():
    body = flask.request.get_json()
    user = User()
    for k, v in body.items():
        setattr(user, k, v)  # expect: http_input
    return "ok"


@app.post("/users")
def create_user():
    body = flask.request.get_json()
    User(**body)  # expect: http_input
    return "ok"


@app.post("/dict")
def update_dict():
    body = flask.request.get_json()
    user = User()
    user.__dict__.update(body)  # expect: http_input
    return "ok"


@app.post("/role")
def set_role():
    data = flask.request.get_json()
    user = User(role=data.get("role"))  # expect: http_input
    user.is_admin = data["is_admin"]  # expect: http_input
    return "ok"


@app.post("/fixed-key-bypasses")
def fixed_key_bypasses():
    body = flask.request.get_json()
    p1 = {"is_admin": body.get("role")}
    User(**p1)  # expect: http_input
    p2 = {**body, "name": body.get("name")}
    User(**p2)  # expect: http_input
    p3 = {"name": body.get("name")}
    p3[body.get("k")] = body.get("v")
    User(**p3)  # expect: http_input
    return "ok"
