# Crypto and session checks

Status: spec, 2026-11-08. Phase 1 built and measured (py-jwt-unverified, py-weak-password-hash, py-predictable-secret). Phase 2 built: py-tls-verify-off, py-session-cookie-flags and py-session-cookie-settings on by default; py-literal-signing-key, py-secret-compare-eq, py-token-in-url and py-csrf-off opt in (`--more-checks`).

## The gap

Rowan has no rule for broken signatures, weak password storage, weak secrets or
unsafe session cookies. These are common in real web apps and agent backends, and
well documented outside any benchmark: OWASP ASVS V2 (authentication), V3 (session),
V6 (cryptography); Bandit B105/B303/B311/B324/B501; CWE-347, 916, 330, 1004, 614,
295, 798, 208. The 2026-11-02 gap analysis counted 16 Langfail ids in this group that
v1 found and v2 does not. The benchmarks only measure the result: no rule is shaped
on a benchmark file.

## Two kinds of check

1. **Flows (phase 1).** Untrusted input reaches a call that trusts it wrongly. These
   fit the existing class YAML (specs/classes) with no new machinery: a source kind,
   a sink pattern, Opengrep taint, the crossfile layer. Evidence tier taint-flow, so
   they can be high.
2. **Settings (phase 2).** A line that is wrong whatever the input: a cookie set
   without `httponly`, `verify=False`, a literal secret key. No flow to compute, so
   pattern-only and capped at medium by the schema.

Phase 1 ships first and on by default. Phase 2 is decided after phase 1 is measured.

## Phase 1: flows

### py-jwt-unverified (CWE-347, high)

A token from the request is decoded without checking its signature, so anyone can
write their own claims (`"sub": "admin"`).

Sink: the token argument of
* PyJWT `jwt.decode(t, ..., options={"verify_signature": False, ...})`, and
  `verify=False` (PyJWT 1.x).
* PyJWT `jwt.decode(t, ..., algorithms=[..., "none", ...])`.
* python-jose `jwt.get_unverified_claims(t)` and `jwt.decode(t, ..., options={"verify_signature": False})`.
* `jwt.api_jwt.decode_complete` with the same options.

Sources: `http_input` (headers, cookies, query, body) and `tool_args`.

Not a sink: `jwt.get_unverified_header(t)`, which libraries call on purpose to pick
the key (`kid`) before a verified decode. Nor an unverified decode when the same token
is decoded again later in the function with a key and an `algorithms` list:
multi-tenant apps (Entra ID, Cognito) read the issuer or tenant first to know which
keys to fetch. A later decode that passes a key and algorithms but also turns the
check off is not told apart; that would need the options compared, and has not been
seen.

Message: decode with a key and a fixed `algorithms=[...]` list; read unverified
claims only to choose the key.

### py-weak-password-hash (CWE-916, medium)

A password from the request is stored or compared as a fast hash (MD5, SHA-1,
SHA-2, with or without a salt). A leaked table is then cracked offline, and a stored
digest that is accepted as the credential works as the password itself.

Sink: the data argument of `hashlib.md5/sha1/sha224/sha256/sha384/sha512/new(...)`,
`hashlib.<x>().update(...)` and `hmac.new(key, msg)`, when the argument's text names a
password (`passw(or)?d|passphrase|pwd`, by metavariable-regex on the expression).
Not `pin` or `passcode`: those are usually codes the server made with `secrets`, whose
SHA-256 is the recommended way to store them. Source `http_input` only.

The name test is what keeps an ETag or a cache key out. It is a guess, so the class
is medium rather than high: high would mean a proven flow into a proven password
store, which a name cannot show. (Rowan has no per-class assumption, so the base
severity says it directly.) Opengrep anchors metavariable-regex at the start of the
expression text, so the regex begins with `.*?`.

Not a sink: `hashlib.pbkdf2_hmac`, `hashlib.scrypt`, bcrypt, argon2, passlib,
`werkzeug.security.generate_password_hash`, Django `make_password`.

Message: use argon2, bcrypt, scrypt or PBKDF2 through the framework's password
helper.

### py-predictable-secret (CWE-330, medium)

A value used as a reset code, token, OTP or session id is made with a predictable
generator. Not a taint flow: the source is the generator itself, as with the
`llm_output` sources, so the class adds a source kind `weak_random`:

* `random.random/randint/randrange/getrandbits/choice/choices/sample/randbytes`
  (Mersenne Twister, recoverable from 624 outputs).
* `uuid.uuid1()` (time and MAC) and `uuid.uuid3/uuid5(...)` (a hash of public input).

`time.time()` was left out: increasing nonces for exchange APIs are made from it on
purpose and are not secrets.

Sink: a value assigned, passed as a keyword or stored as a dict entry under a
secret's name: `otp`, `pin`, `secret`, `api_key`, `session_id`, `session_key`, or a
qualified token, code, key, link or id (`reset_code`, `csrf_token`, `access_token`,
`invite_token`, `verification_code`). A bare `token`, `code`, `key` or `nonce` is not
a secret's name: AI code samples tokens with `random.choice`. Severity medium: the
generator to name flow is computed, the name is a guess.

The kind is new in the schema (`SourceKind.weak_random`, 2026-11-08). Not yet seen:
a secret returned from a function named for it (`def make_session_id(): return
...`), and a `random.Random()` instance.

## Phase 2: settings (pattern-only, medium at most)

Each is one Opengrep search rule, no taint. Candidates, most common first:

* **TLS verification off** (CWE-295): `requests.*(..., verify=False)`,
  `httpx.Client(verify=False)`, `ssl._create_unverified_context()`,
  `ssl.CERT_NONE`, `urllib3.disable_warnings` next to one of these.
* **Session cookie readable by scripts or sent over HTTP** (CWE-1004, 614):
  `set_cookie(name, ...)` in Flask, Django, Starlette and FastAPI where `name` names a
  session or token and `httponly=True` (or `secure=True`) is missing. Django settings
  `SESSION_COOKIE_HTTPONLY = False`, `SESSION_COOKIE_SECURE = False`.
* **Literal signing key** (CWE-798): `SECRET_KEY = "..."`, `app.secret_key = "..."`,
  `app.config["SECRET_KEY"] = "..."`, `jwt.encode(..., "literal", ...)`. Not a
  default in `os.getenv("SECRET_KEY", "...")`, which most projects use for local runs;
  that one would be low.
* **Secret compared with `==`** (CWE-208): an `==` or `!=` between a request value and
  a name matching `token|secret|signature|api_key|hmac|digest`, instead of
  `hmac.compare_digest`.
* **Token read from the URL** (CWE-598): `request.args.get("token" | "access_token" |
  "api_key")` and the FastAPI `Query` equivalents, where the value then reaches an
  auth check.
* **CSRF off** (CWE-352): Django `@csrf_exempt` on a view that accepts POST, Flask-WTF
  `csrf.exempt`, `WTF_CSRF_ENABLED = False`.

Decided (Kenneth, 2026-11-08): TLS and cookies on by default; the rest behind a flag
until measured. Each check is a spec in `rowan2/specs/checks/`: one Opengrep search
rule (no taint), whose result is a pattern-only finding with the matched line as its
only flow step and no source kind. Checks are not part of the cross-file layer.

## Not in scope

* Clickjacking and other missing response headers (CWE-1021): a property of the
  deployment (proxy, CDN), which Rowan cannot see from the code.
* Logic flaws such as a token exchange that signs claims it never checked (larchway
  CWE-347): no syntax marks them.
* TypeScript and Go. After Python is measured: `jsonwebtoken.decode` used for auth,
  `verify(t, k, {algorithms: ["none"]})`, Express `res.cookie(..., {httpOnly: false})`,
  `rejectUnauthorized: false`, Go `InsecureSkipVerify: true`.

## Fixtures (tests/v2/fixtures/rules, `# expect:` on each sink line)

Vulnerable, one file per class:
* `crypto/jwt_unverified.py`: PyJWT `verify_signature: False` on an `Authorization`
  header; `algorithms=["none"]`; PyJWT 1.x `verify=False`; python-jose
  `get_unverified_claims` on a cookie; a FastAPI `Header()` parameter.
* `crypto/weak_password_hash.py`: `hashlib.md5(password.encode())` from a form;
  `sha256(salt + password)`; `.update(form["passwd"])`; `hmac.new(key, pwd)`.
* `crypto/predictable_secret.py`: `reset_code = random.randint(100000, 999999)`;
  `token = str(uuid.uuid1())`; `otp = "".join(random.choices(digits, k=6))`.

Safe:
* `crypto/safe_jwt.py`: `jwt.decode(t, key, algorithms=["HS256"])`;
  `get_unverified_header(t)` then a verified decode; a test helper decoding a token it
  made itself (no request source).
* `crypto/safe_hash.py`: `hashlib.md5(body).hexdigest()` as an ETag;
  `generate_password_hash(password)`; `pbkdf2_hmac("sha256", password, salt, 600_000)`;
  `bcrypt.hashpw`.
* `crypto/safe_random.py`: `secrets.token_urlsafe()`, `uuid.uuid4()`,
  `random.choice(colors)` for a display colour.

## Checks

1. Fixtures pass; `rowan self-test` still three OK.
2. Real code, for false positives: the ten apps cloned for IDOR plus two repos that
   use PyJWT and python-jose directly (for example fastapi/full-stack-fastapi-template,
   which decodes with a key). Every new finding is checked by hand. A class with a
   false positive we cannot fix without a special case is not shipped.
3. Langfail, mutant, larchway: measure only. Report which crypto/session ids now
   match and every new finding that matches no key entry.

## Measured

py-jwt-unverified, 2026-11-08, on local code that calls `jwt.decode` (only the
directories holding the calls):
* hedgerow-testbed lease-assistant: one false positive, the multi-tenant issuer read
  above, now excluded. claims-triage has the same shape (no finding: the token is a
  parameter, not read from a request in that file).
* Three MCP advisories with vulnerable and fixed trees (GHSA-2956-977x-2w3r flyto-core,
  GHSA-9gm9-c8mq-vq7m PraisonAI, GHSA-vv7q-7jx5-f767 fastmcp): 0 findings in either
  tree. None of the three is an unverified decode; they turn off other checks
  (`verify_exp`, `verify_aud`), which this rule does not claim.
* Langfail `core/security.py` decodes unverified, but its token arrives as a
  parameter from another module, so the finding depends on the cross-file walk;
  not seen in a single-directory scan.

Phase 1, 2026-11-08, default flags, Langfail 16e5552 (blind exports), measure only:

* **Langfail:** V44 (unsigned service token) found. The md5 password digest behind V47
  found in its helper `security.py`, not at the key's `api/deps.py` line, so an
  automatic match may not credit it.
* **Larchway:** V47 (sha256 of the passphrase as the CLI key) found, reported three
  times on one line (three sources reach it).
* **Mutant:** nothing after the change below. Before it, `hashlib.sha256(pin)` on a
  `secrets.token_urlsafe` recovery pin was a false positive; `pin` and `passcode`
  were dropped from the password names, since a fast hash is the usual way to store a
  server-made code.
* Not found: the CWE-640 recovery codes (md5 of public details: a derivation, not a
  generator call) and the token exchanges (logic).

Real apps (open-webui, dispatch, polar server, redash, CTFd, microblog,
full-stack-fastapi-template, healthchecks, paperless-ngx, babybuddy):

* open-webui: py-predictable-secret gave 11 false positives (a random model choice
  written into the request dict tainted every field read from it). Fixed by requiring
  the generator call inside the named value; 0 after. One py-jwt-unverified lead,
  `routers/auths.py` token exchange: unverified claims feed the role update, but only
  after the provider's userinfo endpoint accepted the same token. A lead, not a
  confirmed bug.
* The other nine: 0 findings from the three classes.
* polar's full scan crashed in the TypeScript cross-file layer (`_index_ts`,
  `variadic` holding lists), unrelated to these classes; the Python server was scanned
  alone.

Phase 2 (checks-only run, same benchmarks and apps):

* py-session-cookie-flags finds V80 in all three suites (Langfail `ui/views.py:88`,
  mutant `web/pages.py:88`, larchway `routers/studio.py:65`), a session cookie set
  without HttpOnly. The cookie name there is a constant, so the check also reads a
  value from a session or token minting call.
* Fixed on real code before shipping: redash's `csrf_token` cookie (a double-submit
  CSRF cookie must be script-readable, so CSRF cookies are left out) and CTFd's test
  client `set_cookie("localhost", "session", v)` (a test client has no browser).
* The apps' own session cookies all set both flags, and none turns off TLS
  verification: 0 findings on the ten apps after the two fixes.
* py-tls-verify-off: no benchmark id and no real-app hit; it is shipped on its
  fixtures and its low false-positive risk (verify=False only on HTTP client calls).
* Review fixes: py-tls-verify-off also matches a name imported from requests or httpx
  (`from requests import get`). The SESSION_COOKIE_* settings moved to their own check,
  py-session-cookie-settings, which skips settings files for local runs (dev.py,
  local.py, test settings): Secure off there is how a project serves
  http://localhost. Same results on the suites and apps after both.

Opt-in checks (`--more-checks`, `opt_in: true` in the spec; `load_rules()` leaves
them out unless asked, so the MCP server and self-test never run them):

* First run on the ten apps: about 170 findings, nearly all py-secret-compare-eq
  (SQLAlchemy `Model.api_key == x` lookups, asserts in tests, enum compares such as
  `token_type == TokenType.access_token`, fields like `access_token_revoked_at == 0`)
  and 21 py-csrf-off on healthchecks (API, ping and webhook views authenticated by a
  key or signed link, not the login cookie).
* Fixes, each for that reason: a compare side must end in the secret's name and not
  be a class attribute or a call's result; database filters, asserts and test files
  are skipped; `digest` dropped. An exempt view counts only if it uses the logged-in
  user (request.user, current_user, @login_required, LoginRequiredMixin). Signing
  keys in config classes or settings files for tests, CI or local runs are skipped
  (CTFd TestingConfig, babybuddy settings/ci.py).
* After: 10 py-secret-compare-eq, 7 of them plausible timing compares of an API key
  or signature (redash `signature == calculated_signature` twice and two api_key
  compares, healthchecks api_key, open-webui app signature, larchway reset secret)
  and 3 not (open-webui cache check, two polar config compares). One py-token-in-url
  (redash `?api_key=`, real) and one py-csrf-off (redash `csrf.exempt(blueprint)`).
  0 py-literal-signing-key. The leads are not reported anywhere.

## Steps

1. Fixtures for phase 1. Check: they fail (no rule yet).
2. `py-jwt-unverified`. Check: its fixtures pass, others unchanged.
3. `py-weak-password-hash`. Check: same.
4. `py-predictable-secret` and the `weak_random` source kind. Check: same, then the
   real-code run decides whether it ships.
5. Measure (checks 2 and 3), write the results here, then decide phase 2.
