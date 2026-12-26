import flask
import ldap
import ldap3

app = flask.Flask(__name__)


@app.route("/user")
def find_user():
    username = flask.request.args["user"]
    conn = ldap.initialize("ldap://directory.internal")
    return str(conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={username})"))  # expect: http_input


@app.route("/ext")
def find_user_ext():
    username = flask.request.args["user"]
    conn = ldap.initialize("ldap://directory.internal")
    return str(conn.search_ext_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, "(uid=" + username + ")"))  # expect: http_input


@app.route("/ldap3")
def find_user_ldap3():
    username = flask.request.args["user"]
    conn = ldap3.Connection("ldap://directory.internal", auto_bind=True)
    conn.search("dc=example,dc=com", f"(uid={username})")  # expect: http_input
    return str(conn.entries)
