# Rowan v2 backlog

One list for open v2 work. Newest decisions at the top of each section. Remove an item when it lands; the commit message is the record.

## Decisions for Kenneth

- **License model** for v2 (closed source direction; repo is private).
- **CI on the private repo.** Actions are disabled on rowan-v2; private-repo minutes are billed.
- **v1 0.3.13 security release** (SCA symlink secret leak, fixed in 59e859a). Note: 7ae928c renamed private names in v1 `rowan/passes/sca.py`, so a cherry-pick to main may need a small manual merge.
- **Skip tests/ and examples/ by default?** langchainjs's 2 Criticals were in an example and a test file.
- **Mislabelled benchmark cases** (GOD-01, prototype_pollution.js).
- **Design-partner invites.**
- **Benchmark VM** in RG CoxK: deallocated, not deleted. An automated cleanup wiped CoxK once (2026-10-23).
- **Disclosures:** RAGFlow and Ollama drafts are in Google Drive `Security-research/Ragflow` and `Security-research/Ollama`. Not sent.

## Precision

- **Python field-write summaries**, so a constructor keyword does not taint the whole object (letta: 2 Medium false positives, `LLMConfig(handle=...)`). In progress.
- **Struct literal field precision in-file.** Opengrep taints a whole literal when one field is tainted; a strict xfail records it (`crossfile_go/struct_fields_safe`).
- **Go guard with 3 return values** (`AssertURLSafe` shape in ragflow `mcp_client.go`) is not recognised.
- **SSRF with a variable host inside a literal scheme** (`"https://%s/v1/%s"`) is still reported for the trailing input, in all three languages. Conservative.
- **Replicate-style flows**: a URL taken from an upstream API response is treated as user input (2 ragflow findings).

## Recall

- **Nested call arguments** still pass taint through (`Read(ModelPath(name))`), by design, so a sink inside is not hidden. Revisit with return summaries.
- **TS overrides**: a class that inherits the method from a base outside the called type's tree is not followed; library interfaces get no override edges (same as Python).
- **XSS**: bare echo with no HTML tags (pending fixture); `v-html` (Opengrep does not parse .vue); DOM sources (location, postMessage).
- **Java and Kotlin cross-file**: no resolver; every call is reported as not followed.
- **Kotlin guards**: none yet.
- **Python `--authz`**: only Go gin is covered. v1's Python authz pass (about 3,000 lines) has no real-repo precision data.
- **`--authz` evidence**: precision rests on one repo (ragflow). Needs more repos with authenticated gin routes before it can be on by default.

## Coverage honesty

- An abstract or interface call past the override bound stays unresolved and is not also counted in bounds_hit.

## Dependencies (--sca)

- **pdm.lock** is not parsed (v1 does not parse it), so no drift check there.
- **Optional deps** are now skipped by the drift check, but Poetry does lock them.
- **Vuln-symbol pack** rebuild cadence (last rebuilt offline in 136b282).

## Performance

- **Cold scans 5 to 20% slower** at 3031194 than at 0dc9cb4 on the VM. Partly noise; not proven.
- **Peak memory** rose on letta (3293 to 3670 MB), fell on vllm and langflow.

## Process

- **Independent reviews**: run an Antigravity (Gemini) read-only review after each batch of engine changes, then verify each claim before fixing. Two rounds found 14 real bugs.
