# LLM replies fetched over plain HTTP as llm_output sources

Status: built 2026-11-03 (sources `py-llm-http-endpoint` and `ts-llm-http-endpoint`).

## The gap

Rowan treats a model's reply as untrusted (`llm_output`) when it comes from an SDK:
OpenAI (any client, so DeepSeek through `OpenAI(base_url="https://api.deepseek.com")`
is already covered), Anthropic, LiteLLM, the `ollama` library, and the others in
specs/sources.yaml. A reply fetched with a plain HTTP client is not a source, so what
the model says flows into `os.system` or `eval` unseen. Real shapes:

* The Langfail benchmark agents: `requests.post(f"{Config.LLM_OLLAMA_URL}/api/chat",
  json=payload)`, then `resp.json()["message"]["content"]`. These are the
  custom-`run_agent` misses from the 2026-11-02 gap analysis.
* open-webui: `request_url = f'{url.rstrip("/")}/chat/completions'`, sent with aiohttp.

## The endpoints (from the providers' docs, read 2026-11-03)

* **DeepSeek** (api-docs.deepseek.com): base `https://api.deepseek.com`, chat
  `POST /chat/completions`. Text is in `choices[].message.content`, reasoning in
  `choices[].message.reasoning_content`, and streaming (SSE) uses `choices[].delta.*`.
  FIM is `POST https://api.deepseek.com/beta/completions` (text in `choices[].text`).
  The Anthropic-format base is `https://api.deepseek.com/anthropic`.
* **Ollama** (docs.ollama.com/api, github.com/ollama/ollama docs/api.md): local base
  `http://localhost:11434`, or any host it is served from. Chat `POST /api/chat` (text in
  `message.content`) and generate `POST /api/generate` (text in `response`). Both
  stream one JSON object per line by default (`"stream": false` turns that off).
  OpenAI-compatible under `/v1`. Cloud: `https://ollama.com/api/chat` with
  `Authorization: Bearer` an API key.
* **OpenAI-compatible servers in general** (vLLM, LM Studio, llama.cpp server,
  OpenRouter, Ollama's `/v1`): `/chat/completions`, `/v1/completions`, `/v1/responses`.

The whole response is the source. Its JSON fields, the streamed lines and the
reasoning text are all model output, and Opengrep's taint carries through `.json()`,
subscripts and `iter_lines()`.

## The rule

A call is an `llm_output` source when both hold:

1. **An HTTP client sends it.**
   * Python: `requests.post/get/request`, the same on a `requests.Session()`,
     `httpx.post/request`, the same on an `httpx.Client()` / `AsyncClient()`.
   * TypeScript/JavaScript: `fetch(url, ...)`, `axios.post/request(url, ...)` and
     `axios(url, ...)`.
   * aiohttp and urllib are pending (below).
2. **Its URL names a model endpoint.** The URL argument is a string literal, an
   f-string, a concatenation or a template string, or a variable assigned one in the
   same scope. Its text must end (before an optional `?query`) with one of:
   * `/api/chat` or `/api/generate` (Ollama native, local, remote or cloud)
   * `/chat/completions` (DeepSeek, OpenAI-compatible, Ollama `/v1`)
   * `/v1/completions`, `/beta/completions` (legacy and FIM)
   * `/v1/responses`
   * `/v1/messages`, but only when the URL text also names `anthropic`
     (`api.anthropic.com`, DeepSeek's `/anthropic` base). Messaging APIs such as
     Vonage use `/v1/messages` for SMS.

   The URL must not be relative (`"/api/chat"`, `` `/api/chat` ``): a front end calling
   its own back end gets that back end's answer, whose taint the back end's own
   source already carries. A base in a variable or attribute (`f"{BASE}/api/chat"`,
   `OLLAMA_URL + "/api/generate"`) counts.

Embeddings (`/api/embed`, `/api/embeddings`, `/v1/embeddings`) are not sources:
they return vectors, not text.

## Fixtures (tests/v2/fixtures/rules, `# expect: llm_output` on each sink line)

Vulnerable:
* `command/llm_http_ollama.py`: local Ollama chat with `requests.post` and an
  f-string base, read as `resp.json()["message"]["content"]` into `os.system`.
  Generate read as `["response"]`. A remote host literal
  (`"http://gpu-box:11434/api/chat"`). Streamed lines (`iter_lines()`,
  `json.loads(line)`). Ollama cloud (`https://ollama.com/api/chat`).
* `command/llm_http_deepseek.py`: `httpx.post("https://api.deepseek.com/chat/completions",
  ...)`, `choices[0]["message"]["content"]` into `subprocess.run(shell=True)`.
  `reasoning_content` too. An `httpx.AsyncClient()` in an async function. A URL built
  in a variable (`url = f"{base}/chat/completions"`), and one with `?api-version=`.
* `code/llm_http_openai_compatible.py`: a vLLM-style `/v1/completions` into `eval`.
* `ts/llm_fetch_deepseek.ts`: `fetch(`${base}/chat/completions`, ...)` then `await
  res.json()` into `child_process.exec`. axios to Ollama `/api/generate`.
* Regression, already covered: DeepSeek through the OpenAI SDK with `base_url`.

Safe:
* `command/safe_http_not_llm.py`: `requests.post` to an unrelated API; Ollama
  `/api/embeddings`; a relative `"/api/chat"` from a client of the repo's own route;
  Vonage `https://api.nexmo.com/v1/messages`.
* `ts/safe_fetch_own_route.ts`: `fetch("/api/chat")`.

Pending (written, not yet required):
* aiohttp: `async with session.post(url) as resp: await resp.json()` (open-webui's
  shape). Whether Opengrep's taint follows the `as` binding has to be tested first.
* `urllib.request.urlopen(Request(url, data))`.
* A URL held entirely in configuration from another module
  (`requests.post(settings.OLLAMA_CHAT_URL)`). A name heuristic
  (`OLLAMA|DEEPSEEK|LLM|CHAT` + `URL|ENDPOINT`) is possible, but only after measuring
  its precision.

## Checks

1. Fixtures pass (`rowan self-test`, the class fixture tests).
2. Langfail, mutant and larchway: measure only, no tuning. The custom-`run_agent`
   flows should appear. Report the new hits and every new finding that matches no key
   entry.
3. Real code, for false positives: the ten apps cloned for IDOR (open-webui uses
   these endpoints as a proxy) and one repo built on raw Ollama calls. Every new
   finding is checked by hand.
