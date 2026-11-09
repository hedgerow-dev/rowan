# Data exposure checks

Status: built and measured, 2026-11-08. py-debug-mode, py-debug-settings, py-error-exposure (low) and py-secret-in-log on by default; py-user-record-response opt in (`--more-checks`).

## The gap

Rowan has no rule for an app that hands out what it should keep: a debugger on the
network, exception text in an error response, a password in a log line, or a user
record sent back with its password hash. These are common in real web apps and
agent backends, and documented outside any benchmark: OWASP ASVS V7 (errors and
logging) and V8 (data protection); CWE-489, 215, 209, 532, 200 and 213; Bandit B201.
The 2026-11-02 gap analysis counted 11 Langfail ids in this group that v1 found and
v2 does not. The benchmarks only measure the result: no rule is shaped on a
benchmark file.

As for crypto (docs/v2/crypto-session.md), a rule is either a flow (taint, can be
high) or a setting check (pattern-only, medium at most). A rule is on by default
only when its measured noise on the ten real apps is low; otherwise it goes behind
`--more-checks`.

## Part 1: py-debug-mode and py-debug-settings (checks, CWE-489, 215)

A debug switch that serves tracebacks, or a code console, to whoever sends a request.

- Flask or Werkzeug's dev server started with the debugger on **and** bound to all
  interfaces: `app.run(debug=True, host="0.0.0.0")`, `run_simple(...,
  use_debugger=True)` likewise. On the default 127.0.0.1 this is the normal local
  dev loop and is not matched; on 0.0.0.0 the Werkzeug console is on the network,
  guarded only by a PIN built from machine details.
- `FastAPI(debug=True)` and `Starlette(debug=True)`: every unhandled error answers
  with the full traceback.
- Django `DEBUG = True` in a settings module. Settings files for local runs are
  skipped (dev.py, local.py, test settings), as for py-session-cookie-settings.

## Part 2: py-error-exposure (flow, CWE-209)

New source kind `exception`: the details of a caught exception. Sources are the
name bound by `except Exception as e` or `except BaseException as e`, and
`traceback.format_exc()`, `traceback.format_exception(...)`, `sys.exc_info()`.
A narrow catch (`except ValueError as e`) is not a source: its message is usually
written for the user ("invalid date"). A broad catch carries whatever failed,
such as a database error with the query, a file path or a library version.

Sinks: an HTTP response body or error detail: `jsonify`, Flask `Response` and
`make_response`, Django `HttpResponse` and `JsonResponse`, Starlette and FastAPI
responses, `HTTPException(detail=...)`, and a value returned from a Flask view.

## Part 3: py-secret-in-log (flow, CWE-532)

New source kind `credential`: a password, API key or token the app receives or
holds. Sources are values whose own name says so: a variable, attribute, dict key
or `.get()` key ending in password, passwd, secret, secret_key, api_key,
client_secret, private_key or a qualified token (access_token, refresh_token,
auth_token, id_token, bearer_token). Not sources: a bare `token` (AI code logs
token counts), a name that only starts with the word (password_hash,
api_key_id), and the hash itself.

Sinks: the arguments of a logging call (`logging.info`, `logger.warning`,
`log.debug`, loguru, structlog). `print` is not a sink: CLIs print a new key to the
user on purpose. Sanitizers: `len`, `bool`, a slice that keeps a few characters
(`key[:4]`), a hash, and functions named mask, redact or obfuscate.

Two more sanitizers keep the secret from spreading to what it touches. A call's
result is not the secret passed into it (a response fetched with an API key, a user
built from a password), except for calls that keep the text: str, repr, format,
join, json.dumps, dict, list and string methods. And a field of a record named for
a token (refresh_token.id, access_token.client_id) is not the token, unless the
field has a secret's name itself or is how a wrapper hands out its value
(form.password.data, get_secret_value()).

## Part 4: py-user-record-response (check, CWE-213)

A user record serialised whole, so its password hash and flags leave the server.

- A Django REST Framework `ModelSerializer` for `User` (or `get_user_model()`)
  with `fields = "__all__"` and no `write_only` setting for the password.
- `model_to_dict(user)`, `user.__dict__`, `serializers.serialize("json",
  User.objects...)` or `User.objects.values()` with no field list, passed to a
  response.

Not covered: a FastAPI route that returns an ORM user without a `response_model`.
That needs the model's fields from another file, which a check cannot see.

## Measured (2026-11-08)

Ten real apps, the same clones as crypto: CTFd, babybuddy, dispatch, the
full-stack FastAPI template, healthchecks, microblog, open-webui, paperless-ngx,
polar and redash. After each run, a grep of the apps for the same shapes looked
for misses.

- **py-debug-mode, py-debug-settings: 0.** No misses: CTFd's `app.run(debug=True)`
  binds 127.0.0.1, and its `DEBUG = True` is in a testing config class.
- **py-error-exposure: 80** (open-webui 76, dispatch 2, polar 2). Each is a broad
  catch's `str(e)` sent as an HTTPException detail or response body, so each is
  correct by the rule. Most are on admin-only routes and leak little, which is why
  the base severity is low. A first draft reported a Flask view's
  `return jsonify(...)` twice (response body and route return); the route-return
  sink now skips a returned response object.
- **py-secret-in-log: 71 on the first draft, 1 now.** The first draft let taint
  through every call and attribute read, so any response fetched with a key, and
  any field of a token record, counted as the key. The two sanitizers above fixed
  that. The one left is noise: paperless logs an `account` after saving a new token
  into `account.password`, and the whole record counts as holding it. No misses:
  the apps' log calls that name a secret log only its id or the event.
- **py-user-record-response: 0.** No misses: the apps' `fields = "__all__"`
  serializers are for other models. Opt in until real code shows it working.
