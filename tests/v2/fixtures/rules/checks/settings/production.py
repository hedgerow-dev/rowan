"""Production settings that turn the session cookie's flags off
(py-session-cookie-settings)."""

from flask import Flask

app = Flask(__name__)

SESSION_COOKIE_HTTPONLY = False  # expect: check
app.config["SESSION_COOKIE_SECURE"] = False  # expect: check
app.config.update(SESSION_COOKIE_HTTPONLY=False)  # expect: check
