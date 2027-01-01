# Engineering Spec: Java and Kotlin Cross-File Call Resolution in Rowan v2

Decision recorded (2026-12-31): build Option A (`rowan2/resolve_jvm.py` using `tree-sitter-java` and `tree-sitter-kotlin`, feeding `rowan2/crossfile.py`). For Spring/DI interfaces, a unique repo implementation resolves with `how="type-resolved"` (keeps full severity); 2+ repo implementations resolve with `how="override"` (bounded by `MAX_TARGETS = 8` in `crossfile.py`, excluding JDK marker interfaces).

Note: Spec files in `rowan2/specs/classes/` are named `java-*.yaml` (9 files) and `kotlin-*.yaml` (9 files), plus `rowan2/specs/checks/java-tls-verify-off.yaml`.

## 1. Option Comparison and Recommendation

| Criterion | Option A: `resolve_jvm.py` (`tree-sitter-java` + `tree-sitter-kotlin` -> `crossfile.py`) | Option B: Opengrep `--enable-interfile` | Option C: Hybrid (A for edges + B for taint) |
| --- | --- | --- | --- |
| Build-free operation | Yes (pure syntax trees, no `javac`/`kotlinc`/Maven/Gradle, runs no repo code) | Yes | Yes |
| Argument/receiver precision | `_bind`/`_binds` in `crossfile.py` handles receivers, varargs, and Kotlin named args | `--enable-interfile` implies `--taint-intrafile`, disabled in `rowan2/opengrep.py` due to off-by-one `self.m(a, b)` binding | Duplicate/conflicting call-graph semantics |
| Spring DI / interface dispatch | Explicit control: unique impl `type-resolved`, multi-impl `override`, `MAX_TARGETS = 8`, Lombok synthetic ctors/getters | Opaque black box; no control over fan-out or DI heuristics | Hard to reconcile differing edges |
| Schema, assumptions, coverage | Native `CallEdge`, `Assumption`, `Stats(calls_unresolved, bounds_hit)` | No per-call assumption tagging or `calls_unresolved` breakdown | Partial / inconsistent |
| `guards` / `deps` / `entries` / `authz` integration | Reuses `CallEdge` and offset tables directly | Emits no `CallEdge` or offset tables | Still needs A |
| Dependencies / license | Two small MIT PyPI wheels (`tree-sitter` already a core dep) | Zero new deps | Same deps as A |
| Speed / caching | Single-pass parse, JSON cache keyed on file digests, incremental Opengrep rounds | Built-in OCaml graph | Slowest |
| Maintenance | Follows proven `resolve_go.py` pattern | Minimal Python code, tied to Opengrep interfile regressions | Highest |

**Recommendation: Option A (`rowan2/resolve_jvm.py`).**

## 2. Module and Interface Design

### 2.1 `rowan2/resolve_jvm.py`

Mirrors `rowan2/resolve_go.py` and reuses `CallEdge`, `_cache_dir`, `_order`, `_save` (`rowan2/resolve_py.py`), plus `_edges`, `_well_formed` (`rowan2/resolve_ts.py`).

```python
CACHE_FORMAT = 1
MAX_DEPTH = 64
MAX_INHERIT = 8
RESOLVER = opengrep._source_hash(Path(__file__))

class ResolverError(RuntimeError): ...

def version() -> str:
    """Return 'tree-sitter-java <v>; tree-sitter-kotlin <v>' (or 'unknown')."""

def resolve_calls(
    root: Path,
    cache: bool = True,
) -> tuple[list[CallEdge], dict[str, dict]]:
    """Return (edges, tables) for all .java, .kt, .kts files under root."""
```

- **Shared index across Java and Kotlin**: Parse all `opengrep.sources(root, {"java", "kotlin"})` files into one `_Repo` index so Java<->Kotlin edges resolve in one pass.
- **`CallEdge` fields**: `(caller, file, line, col, callee, callee_file, callee_line, how)`.
  - `caller` / `callee`: `<pkg>.<OuterClass>.<InnerClass>.<method>`; Kotlin top-level functions: `<pkg>.<FileBase>Kt.<fn>` (or `@file:JvmName` value); constructors: `<pkg>.<Class>.<init>`.
  - `how`: `"type-resolved"` for static calls, constructors, concrete receiver with no repo overrides, unique repo impl of an interface/abstract class, Kotlin top-level/object calls; `"override"` for 2+ repo impls or concrete class with repo overrides; `"name-match"` for unknown receiver matching exactly one repo type on `(name, arity)`; `"unresolved"` otherwise.
- **Tables shape** (validated by `resolve_ts._well_formed`):
  - `funcs`: `[qualname, name, line, cls_or_none, [param_names]]`
  - `params`: `[start_byte, qualname, param_name]`
  - `variadic`: `[qualname, last_param_name]` (2-element list, never bare string)
  - `calls`: `[start, end, line, col, token_or_none, receiver_or_none, [[arg_s, arg_e], ...], star]`
  - `returns`: `[start_byte, end_byte, qualname]` (including Kotlin expression bodies)
  - `spans`: `[start_byte, end_byte, qualname]`
  - `stores`: `[]`, `tools`: `[]`
- **Cache key** (`<cache_dir>/calls-jvm-<sha256(str(root))[:32]>.json`): `format`, `resolver`, `grammar` (`[tree_sitter_ver, version()]`), `tree` (`{rel: _digest(root, rel)}`). Skipped if `_cache_dir().resolve().is_relative_to(root)`.

### 2.2 `_SYNTAX["java"]` and `_SYNTAX["kotlin"]` in `rowan2/crossfile.py`

- `languages`: `OPENGREP_LANGUAGES["java"]` / `OPENGREP_LANGUAGES["kotlin"]`.
- `ctor`: `"<init>"`.
- `strict_opaque`: `True` and `guessed_receivers`: `True` (same reason as Go: no full JDK/library classpath, so unresolved calls and sink-word guesses must never hide library sinks).
- `builtin_methods`: common `Object`/`String`/`Collection`/`Map`/`Stream`/`Optional` methods plus Kotlin stdlib (`let`, `also`, `apply`, `run`, `with`, `takeIf`, `takeUnless`, `toInt`, `toLong`, `orEmpty`, etc.).
- `_Lines`: split `.java`, `.kt`, `.kts` on `\n` (after bare-`\r` -> `\n` normalization in `resolve_jvm.py`, matching `opengrep.py` and preserving byte offsets).
- `opaque_calls`: `e.callee.endswith(".<init>")` cleanly excludes JVM constructors without relying on `startswith("class ")`.

### 2.3 Integration in `rowan2/scan.py`

- Import `resolve_jvm` alongside `resolve_go`.
- Replace the unconditional `gaps["java"]` / `gaps["kotlin"]` fallback with `resolve_jvm.resolve_calls(target, cache=cache)` (falling back to `gaps` on `ResolverError`), appending `resolve_jvm.version()` to `versions`.
- Phase 1 splits edges/tables by extension (`.java` vs `.kt`/`.kts`) for `opaque_calls`, `sanitizers`, and `crossfile.analyze`, storing `stats["java"]` and `stats["kotlin"]`.

## 3. JVM-Specific Resolution Mechanics (Build-Free)

- **Packages & imports**: Java `package_declaration`, Kotlin `package_header`, explicit/aliased imports, wildcard imports, Java `import static`, same-package visibility across `.java` and `.kt`, nested/inner classes, Kotlin top-level functions + synthetic `<pkg>.<@file:JvmName or FileBase + "Kt">` facade for Java callers.
- **Receiver typing**: locals (`var`, `val`, `for`, `catch`, `instanceof` pattern, nullable `?` stripping), fields (including Spring `@Autowired`/`@Inject`/`private final`), Kotlin primary constructor `val`/`var` properties, Java `record` components, `this`/`super`, static class / Kotlin `object` / `companion object`, chained calls (depth-capped at `MAX_DEPTH`).
- **Interface & override dispatch**: walk `extends`/`implements`/`: SuperType` up to `MAX_INHERIT = 8`, excluding JDK marker interfaces (`Runnable`, `Callable`, `Serializable`, `Closeable`, `AutoCloseable`, `Comparable`, `Iterable`, `Cloneable`). Unique repo impl -> `type-resolved`; 2+ repo impls -> `override` (capped at `MAX_TARGETS = 8` in `crossfile.py`).
- **Overloading & arity**: index `(owner, name)` as lists of `_Def` with `(min_arity, max_arity, variadic)`. Handle Java varargs (`T...`) and Kotlin defaults/`vararg`.
- **Lombok (syntax-level)**: `@RequiredArgsConstructor`, `@AllArgsConstructor`, `@NoArgsConstructor`, `@Data`, `@Value`, `@Getter`, `@Setter`, `@Builder`, `@SuperBuilder`.
- **Lambdas & method refs**: `obj::bar`, `Type::staticBar`, `Type::new`, Kotlin scope functions (`let`, `also`, `apply`, `run`, `with`) binding `it`/implicit `this`.
- **Line/col coordinates**: 1-based line, 0-based Unicode code-point column after replacing bare `\r` with `\n`.

## 4. Dependencies and Licensing

| Package | Version | License | Notes |
| --- | --- | --- | --- |
| `tree-sitter` | `>=0.23,<1.0` | MIT | Already installed |
| `tree-sitter-java` | `>=0.23,<1.0` | MIT | `cp39-abi3` wheels for macOS arm64, Linux amd64, Windows |
| `tree-sitter-kotlin` | `>=1.1,<2.0` | MIT | `cp39-abi3` wheels for macOS arm64, Linux amd64 |

## 5. Phased Implementation Plan

1. Add `tree-sitter-java` and `tree-sitter-kotlin` to `pyproject.toml`, install into `.venv`, and probe AST node/field names and Opengrep v2.2.0 patterns.
2. Implement `rowan2/resolve_jvm.py` with shared Java + Kotlin indexing, resolution, and caching.
3. Wire `_SYNTAX["java"]`, `_SYNTAX["kotlin"]`, `_Lines`, and `scan.py`.
4. Add focused unit + end-to-end tests in `tests/v2/test_crossfile_jvm.py`; verify zero regressions in `tests/v2/test_rules.py -k "java or kotlin"`.
5. Phase 2 follow-ups: multi-language `_Walk` for mixed Java<->Kotlin taint stitching, `call_keywords` for Kotlin named args, `_DB_HANDLE` for `jdbcTemplate`/`entityManager`, JVM support in `guards.py`/`authz.py`/`entries.py`.

## 6. Risks and Non-Goals

- **Risks**: broad interface fan-out (mitigated by `MAX_TARGETS = 8` and JDK marker exclusion); Opengrep v2.2.0 Java/Kotlin pattern quirks (verified against the binary before wiring); mixed-language walk gap until Phase 2.
- **Non-goals (Phase 1)**: reflection, bytecode/JAR inspection, Spring XML/`@Qualifier`/`@Primary`/`@Profile`, dynamic proxies/AOP, cross-package Kotlin extension receivers, Maven/Gradle dependency parsing, JVM `guards.py`/`authz.py`/`entries.py`/`deps.py`.
