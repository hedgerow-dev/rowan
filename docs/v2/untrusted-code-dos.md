# Untrusted code, regex and config checks

Status: built and measured, 2026-11-10. Three new py-code-execution sinks, py-trust-remote-code, py-regex-injection and py-config-injection, all on by default.

## The gap

The 2026-11-02 gap analysis counted 7 Langfail ids for untrusted code (CWE-829) and 6
for DoS, validation and config (CWE-1333, 400, 20, 15) that v1 found and v2 has no
rule for. The classes are common in real AI and web code and documented outside any
benchmark: Hugging Face's own warning on `trust_remote_code`, PyTorch's on
`torch.hub.load`, OWASP's ReDoS page, CWE-15. The benchmarks only measure the
result: no rule is shaped on a benchmark file.

v2 already reports a module name from input passed to `importlib.import_module` or
`__import__` (py-code-execution, dynamic-import).

## Part 1: code chosen by input (py-code-execution sinks, CWE-94)

New sinks in the existing class, so each is a flow and can be critical:

- **remote-code-model:** a model or dataset name passed with
  `trust_remote_code` on to `from_pretrained`, `transformers.pipeline`,
  `datasets.load_dataset` or `SentenceTransformer`. That runs the repo's Python.
  A flag read from settings counts as on (open-webui passes
  `trust_remote_code=RAG_EMBEDDING_MODEL_TRUST_REMOTE_CODE`); only a literal
  False does not.
- **torch-hub-load:** the repo passed to `torch.hub.load`, which imports the repo's
  `hubconf.py`.
- **package-install:** a package name in a list-form `pip install` (subprocess,
  `python -m pip`, `uv pip`, `pip.main`). Installing runs the package's build code.
  py-command-injection does not cover list-form subprocess calls. The list may be
  the start of a concatenation (`[sys.executable, "-m", "pip", "install"] +
  packages`), the shape open-webui's plugin loader uses.

## Part 2: py-trust-remote-code (check, CWE-829)

`trust_remote_code=True` with no `revision=`. The Python in the model repo runs on
every load, and without a pinned commit whoever controls the repo can change it
later. With `revision=` pinned, the code is the code that was reviewed.

## Part 3: py-regex-injection (flow, CWE-1333)

Input used as the pattern of `re.compile`, `re.search`, `re.match`,
`re.fullmatch`, `re.findall`, `re.finditer`, `re.sub`, `re.subn` or `re.split`
(and the `regex` module's). Python's engine backtracks, so a crafted pattern such
as `(a+)+$` holds a worker for minutes. `re.escape` clears it, and so does a
lookup in a module-level table of patterns. Medium: the impact is availability.

## Part 5: py-config-injection (flow, CWE-15)

Input that chooses which setting is written: the key of `os.environ[...] = ...`,
`os.putenv` or `os.environ.setdefault`; a whole dict passed to
`os.environ.update` or a Flask `app.config.update`; the key of `app.config[...]`;
the name in `setattr(settings, name, value)` on an object named settings or config.
An environment key from input can set `LD_PRELOAD` or `PYTHONPATH` for every child
process, and a config dict can replace `SECRET_KEY`. A fixed key with a value from
input (an admin page saving an API key) is not matched. High.

Two things clear it. A name looked up in a module-level allow-list
(`ALLOWED.get(name)`) is one of the table's own values. And the keys of a pydantic
model's `model_dump()` or `dict()` are the fields its class declares, so the key
variable of the common update loop (`for field, value in
body.model_dump().items(): setattr(settings, field, value)`, as in dispatch's user
settings) names only settings the schema names. Only that loop variable is
cleared: values, and a name read from the dump by subscript, stay input. Django's
`request.POST.dict()` has the client's keys and is not cleared. Known gap: a model
declared with `extra="allow"` also dumps keys the client added.

## Measured (2026-11-10)

Ten real apps, the same clones as data exposure. Each rule ran in-file on all ten,
then a grep of the apps for the same shapes looked for misses, and dispatch got one
full cross-file scan.

- **py-code-execution, new sinks: 0 in-file.** open-webui's plugin loader installs
  the requirements named in a plugin's header with `[sys.executable, "-m", "pip",
  "install"] + ...`; the first draft missed the concatenation, and the sink now
  matches it. Its three `trust_remote_code=<setting>` loads take the model name
  from config, not from a request in the same file.
- **py-trust-remote-code: 0.** No literal `trust_remote_code=True` in the ten apps.
- **py-regex-injection: 0 in-file, 3 cross-file in dispatch.** All three are the
  same real shape: an entity type's `regular_expression` field arrives through the
  API and is compiled in entity/service.py. Correct by the rule.
- **py-config-injection: 0, in-file and cross-file.** The first draft would have
  reported dispatch's user-settings update loop (`setattr(settings, field, value)`
  over a pydantic model's fields); the model_dump sanitizer is the fix. The other
  greps (`os.environ.update` in polar and paperless) are build and test scripts
  with no request input.
