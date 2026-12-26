import flask
import ldap
import ldap3

app = flask.Flask(__name__)


@app.route("/users")
def list_users():
    _requested = flask.request.args.get("note", "")
    conn = ldap.initialize("ldap://directory.internal")
    return str(conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, "(objectClass=person)"))


@app.route("/ldap3")
def list_ldap3():
    _requested = flask.request.args.get("note", "")
    conn = ldap3.Connection("ldap://directory.internal", auto_bind=True)
    conn.search("dc=example,dc=com", "(objectClass=person)")
    return str(conn.entries)
