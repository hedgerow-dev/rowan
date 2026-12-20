// Guard check cases for TypeScript and JavaScript, the counterpart of cases.py.
// Each function named guarded_* must be suppressed and each kept_* must be kept.
// The line marked `// sink: <expr>` is the sink, and <expr> is the expression
// Opengrep reports there. The first parameter is the source. Never compiled; the
// names it calls do not need to exist.

import * as fs from "fs";
import * as path from "path";

const ALLOWED_HOSTS = ["a.example", "b.example"];
const allowedModes = new Set(["fast", "slow"]);
const ALLOWED_TEXT = "a.example,b.example";
const BLOCKED_HOSTS = ["evil.example"];
const BASE_DIR = "/srv/data";
const baseDir = "/srv/data";
const API_BASE = "https://api.example.com/v1/";
const NAME_RE = /^[a-z]{1,20}$/;
const LOOSE_RE = /[a-z]+/;
let mutableBase = "/srv/data";
export const EXPORTED_HOSTS = ["a.example", "b.example"];
const shadowedHosts = ["a.example", "b.example"];
// A base and prefix built at load time from constants: as fixed as a literal.
const DERIVED_ROOT = path.resolve("/srv/data");
const DERIVED_PREFIX = DERIVED_ROOT + path.sep;
const DERIVED_TEMPLATE = `${DERIVED_ROOT}/`;
const DERIVED_NO_SEP = DERIVED_ROOT;

// Closed shapes with an exiting branch: suppressed.

function guarded_includes_const(host: string) {
  if (!ALLOWED_HOSTS.includes(host)) {
    throw new Error("unknown host");
  }
  return fetch(host); // sink: host
}

function guarded_set_has_const(mode: string) {
  if (!allowedModes.has(mode)) return null;
  return fetch(mode); // sink: mode
}

function guarded_includes_literal(host: string) {
  if (!["a.example", "b.example"].includes(host)) return;
  return fetch(host); // sink: host
}

function guarded_path_resolve_then_startswith_sep(name: string) {
  const full = path.resolve(BASE_DIR, name);
  if (!full.startsWith(BASE_DIR + path.sep)) {
    throw new Error("outside the base");
  }
  return fs.readFileSync(full); // sink: full
}

function guarded_path_normalize_template_sep(name: string) {
  const full = path.normalize(name);
  if (!full.startsWith(`${BASE_DIR}/`)) return;
  return fs.readFileSync(full); // sink: full
}

function guarded_path_inline_resolve(p: string) {
  if (!path.resolve(p).startsWith(baseDir + "/")) throw new Error("outside");
  return fs.readFileSync(p); // sink: p
}

async function guarded_path_await_realpath(name: string) {
  const real = await fs.promises.realpath(name);
  if (!real.startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(real); // sink: real
}

function guarded_cmd_regex_literal(name: string) {
  if (!/^[a-z]{1,20}$/.test(name)) {
    return;
  }
  return exec("ls " + name); // sink: "ls " + name
}

function guarded_cmd_regex_const(name: string) {
  if (!NAME_RE.test(name)) throw new Error("bad name");
  return exec(name); // sink: name
}

function guarded_url_host_allowlist(url: string) {
  if (!ALLOWED_HOSTS.includes(new URL(url).host)) throw new Error("host");
  return fetch(url); // sink: url
}

function guarded_url_parsed_hostname(url: string) {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) return null;
  return fetch(url); // sink: url
}

function guarded_sql_is_integer(id: unknown) {
  if (!Number.isInteger(id)) throw new TypeError("id");
  return db.query("SELECT * FROM t WHERE id = " + id); // sink: "SELECT * FROM t WHERE id = " + id
}

function guarded_sql_typeof_number(limit: unknown) {
  if (typeof limit !== "number") return;
  return db.query(`SELECT * FROM t LIMIT ${limit}`); // sink: `SELECT * FROM t LIMIT ${limit}`
}

function guarded_url_prefix(url: string) {
  if (!url.startsWith("https://api.example.com/")) return null;
  return fetch(url); // sink: url
}

function guarded_url_prefix_const(url: string) {
  if (!url.startsWith(API_BASE)) return null;
  return fetch(url); // sink: url
}

function guarded_cmd_or_exit(name: string) {
  if (!name || !NAME_RE.test(name)) process.exit(1);
  return exec(name); // sink: name
}

function guarded_alias(url: string) {
  const checked = url;
  if (!ALLOWED_HOSTS.includes(checked)) return;
  return fetch(url); // sink: url
}

function guarded_bool_const(host: string) {
  const ok = ALLOWED_HOSTS.includes(host);
  if (!ok) return;
  return fetch(host); // sink: host
}

function guarded_sink_nested_after(host: string, flag: boolean) {
  if (!ALLOWED_HOSTS.includes(host)) return null;
  if (flag) {
    return fetch(host); // sink: host
  }
  return null;
}

function guarded_cmd_continue_same_loop(names: string[]) {
  for (const name of names) {
    if (!NAME_RE.test(name)) continue;
    exec(name); // sink: name
  }
}

function guarded_branch_allowlist(host: string) {
  if (ALLOWED_HOSTS.includes(host)) {
    return fetch(host); // sink: host
  }
  return null;
}

const guarded_arrow = (host: string) => {
  if (!ALLOWED_HOSTS.includes(host)) return;
  return fetch(host); // sink: host
};

function guarded_path_prefix_derived_const(name: string) {
  const full = path.resolve(DERIVED_ROOT, name);
  if (!full.startsWith(DERIVED_PREFIX)) throw new Error("outside");
  return fs.readFileSync(full); // sink: full
}

function guarded_path_prefix_derived_template_const(name: string) {
  const full = path.resolve(DERIVED_ROOT, name);
  if (!full.startsWith(DERIVED_TEMPLATE)) return null;
  return fs.readFileSync(full); // sink: full
}

function guarded_path_prefix_or_base_itself(name: string) {
  const full = path.resolve(DERIVED_ROOT, name);
  if (!full.startsWith(DERIVED_PREFIX) && full !== DERIVED_ROOT) throw new Error("outside");
  return fs.readFileSync(full); // sink: full
}

function guarded_url_host_equals_const(url: string) {
  if (new URL(url).hostname !== "api.example.com") return null;
  return fetch(url); // sink: url
}

function guarded_cmd_equals_either_const(mode: string) {
  if (mode !== "fast" && mode !== "slow") throw new Error("mode");
  return exec("run --" + mode); // sink: "run --" + mode
}

function guarded_path_regex_on_property(body: { id: string; name: string }) {
  if (!NAME_RE.test(body.id)) return null;
  return fs.readFileSync(path.join(BASE_DIR, body.id)); // sink: path.join(BASE_DIR, body.id)
}

class Service {
  guarded_method(host: string) {
    if (!allowedModes.has(host)) {
      throw new Error("unknown");
    }
    return fetch(host); // sink: host
  }
}

// Not guards: kept.

function kept_path_prefix_derived_const_without_separator(name: string) {
  // "/srv/data-private/x" starts with "/srv/data".
  const full = path.resolve(DERIVED_ROOT, name);
  if (!full.startsWith(DERIVED_NO_SEP)) throw new Error("outside");
  return fs.readFileSync(full); // sink: full
}

function kept_path_prefix_or_other_value(name: string, other: string) {
  const full = path.resolve(DERIVED_ROOT, name);
  if (!full.startsWith(DERIVED_PREFIX) && full !== other) throw new Error("outside");
  return fs.readFileSync(full); // sink: full
}

function kept_cmd_equals_parameter(mode: string, expected: string) {
  if (mode !== expected) throw new Error("mode");
  return exec("run --" + mode); // sink: "run --" + mode
}

function kept_cmd_either_const_or_anything(mode: string, flag: boolean) {
  // Leaves mode "fast", or anything when flag is set.
  if (mode !== "fast" && !flag) throw new Error("mode");
  return exec("run --" + mode); // sink: "run --" + mode
}

function kept_path_regex_on_other_property(body: { id: string; name: string }) {
  if (!NAME_RE.test(body.name)) return null;
  return fs.readFileSync(path.join(BASE_DIR, body.id)); // sink: path.join(BASE_DIR, body.id)
}

function kept_path_property_reassigned(body: { id: string; name: string }, other: string) {
  if (!NAME_RE.test(body.id)) return null;
  body.id = other;
  return fs.readFileSync(path.join(BASE_DIR, body.id)); // sink: path.join(BASE_DIR, body.id)
}

function kept_path_property_and_spread(body: { id: string; parts: string[] }) {
  if (!NAME_RE.test(body.id)) return null;
  return fs.readFileSync(path.join(BASE_DIR, body.id, ...body)); // sink: path.join(BASE_DIR, body.id, ...body)
}

function kept_path_prefix_without_separator(p: string) {
  // "/srv/data-evil/x" passes.
  const full = path.resolve(BASE_DIR, p);
  if (!full.startsWith(BASE_DIR)) throw new Error("outside");
  return fs.readFileSync(full); // sink: full
}

function kept_path_startswith_unresolved(p: string) {
  // "/srv/data/../../etc/passwd" passes.
  if (!p.startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(p); // sink: p
}

function kept_path_join_checked_raw_sink(p: string) {
  // path.join does not restart at an absolute part: join(BASE, "/etc/passwd")
  // is under BASE, but the sink reads p itself.
  if (!path.join(BASE_DIR, p).startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(p); // sink: p
}

function kept_path_prefix_mutable_base(p: string) {
  const full = path.resolve(p);
  if (!full.startsWith(mutableBase + "/")) throw new Error("outside");
  return fs.readFileSync(full); // sink: full
}

function kept_path_prefix_on_parameter(p: string, base: string) {
  const full = path.resolve(p);
  if (!full.startsWith(base + "/")) return null;
  return fs.readFileSync(full); // sink: full
}

function kept_path_endswith(name: string) {
  if (!name.endsWith(".txt")) return null;
  return fs.readFileSync(name); // sink: name
}

function kept_cmd_regex_unanchored(name: string) {
  // "abc; rm -rf /" contains a match.
  if (!/[a-z]+/.test(name)) return;
  return exec(name); // sink: name
}

function kept_cmd_regex_end_only(name: string) {
  if (!/[a-z]+$/.test(name)) return;
  return exec(name); // sink: name
}

function kept_cmd_regex_alternation(name: string) {
  if (!/^b|[a-z]+$/.test(name)) return;
  return exec(name); // sink: name
}

function kept_cmd_regex_multiline(name: string) {
  // Under the m flag, $ matches before a newline: "abc\nrm -rf /".
  if (!/^[a-z]+$/m.test(name)) return;
  return exec(name); // sink: name
}

function kept_cmd_regex_backslash_z(name: string) {
  // JavaScript has no \Z anchor; it is a literal Z.
  if (!/^[a-z]+\Z/.test(name)) return;
  return exec(name); // sink: name
}

function kept_cmd_regex_const_unanchored(name: string) {
  if (!LOOSE_RE.test(name)) return;
  return exec(name); // sink: name
}

function kept_includes_on_string_literal(host: string) {
  // String includes is a substring test: "a" passes.
  if (!"a.example,b.example".includes(host)) return;
  return fetch(host); // sink: host
}

function kept_includes_on_string_const(host: string) {
  if (!ALLOWED_TEXT.includes(host)) return;
  return fetch(host); // sink: host
}

function kept_unnamed_membership(host: string, hosts: string[]) {
  if (!hosts.includes(host)) return null;
  return fetch(host); // sink: host
}

function kept_branch_picker(url: string) {
  if (isInternal(url)) {
    return callInternal(url);
  } else {
    return fetch(url); // sink: url
  }
}

function kept_allowlist_hit_returns(host: string) {
  if (ALLOWED_HOSTS.includes(host)) return cached(host);
  return fetch(host); // sink: host
}

function kept_guard_in_sibling_branch(host: string, mode: string) {
  if (mode === "strict") {
    if (!ALLOWED_HOSTS.includes(host)) return null;
  } else {
    return fetch(host); // sink: host
  }
  return null;
}

function kept_guard_after_sink(host: string) {
  const data = fetch(host); // sink: host
  if (!ALLOWED_HOSTS.includes(host)) return null;
  return data;
}

function kept_guard_on_other_variable(host: string, port: string) {
  if (!ALLOWED_HOSTS.includes(port)) return null;
  return fetch(host); // sink: host
}

function kept_branch_only_logs(host: string) {
  if (!ALLOWED_HOSTS.includes(host)) {
    console.warn("unknown host", host);
  }
  return fetch(host); // sink: host
}

function kept_cmd_continue_sink_after_loop(names: string[]) {
  let name = "";
  for (name of names) {
    if (!NAME_RE.test(name)) continue;
    console.log(name);
  }
  exec(name); // sink: name
}

function kept_reassigned_after_guard(host: string) {
  if (!ALLOWED_HOSTS.includes(host)) return null;
  host = nextHost();
  return fetch(host); // sink: host
}

function kept_reassigned_later_in_loop(host: string) {
  if (!ALLOWED_HOSTS.includes(host)) return null;
  while (true) {
    fetch(host); // sink: host
    host = nextHost();
  }
}

function kept_reassigned_in_closure(host: string) {
  const change = () => {
    host = nextHost();
  };
  if (!ALLOWED_HOSTS.includes(host)) return null;
  change();
  return fetch(host); // sink: host
}

function kept_raise_swallowed(host: string) {
  try {
    if (!ALLOWED_HOSTS.includes(host)) throw new Error(host);
  } catch (err) {
    console.log(err);
  }
  return fetch(host); // sink: host
}

function kept_second_local_unguarded(host: string, p: string) {
  if (!ALLOWED_HOSTS.includes(host)) return null;
  return fetch(host + p); // sink: host + p
}

function kept_and_is_not_a_guard(column: string, strict: boolean) {
  if (strict && !NAME_RE.test(column)) return null;
  return db.query("SELECT " + column); // sink: "SELECT " + column
}

function kept_url_prefix_without_slash(url: string) {
  // "https://api.example.com.evil.net/" passes.
  if (!url.startsWith("https://api.example.com")) return null;
  return fetch(url); // sink: url
}

function kept_cmd_startswith(cmd: string) {
  // "ls; rm -rf /" passes.
  if (!cmd.startsWith("ls")) return null;
  return exec(cmd); // sink: cmd
}

function kept_sql_typeof_string(id: unknown) {
  if (typeof id !== "string") return;
  return db.query("SELECT * FROM t WHERE id = " + id); // sink: "SELECT * FROM t WHERE id = " + id
}

function kept_url_is_integer(host: unknown) {
  // http://2130706433/ is 127.0.0.1: a number is no SSRF guard.
  if (!Number.isInteger(host)) return;
  return fetch(`http://${host}/`); // sink: `http://${host}/`
}

function kept_url_host_of_other_object(url: string, config: { host: string }) {
  if (!ALLOWED_HOSTS.includes(config.host)) return;
  return fetch(url); // sink: url
}

function kept_branch_or(host: string, flag: boolean) {
  if (ALLOWED_HOSTS.includes(host) || flag) {
    return fetch(host); // sink: host
  }
  return null;
}

function kept_branch_else(host: string) {
  if (ALLOWED_HOSTS.includes(host)) {
    return null;
  } else {
    return fetch(host); // sink: host
  }
}

function kept_switch_fallthrough(host: string, kind: number) {
  switch (kind) {
    case 1:
      if (!ALLOWED_HOSTS.includes(host)) return;
    case 2:
      return fetch(host); // sink: host
  }
}

function kept_generic_predicate(host: string) {
  if (!validate(host)) return null;
  return fetch(host); // sink: host
}

function kept_url_object_sink(url: string) {
  // The URL object's host was checked, but a call may change it before the sink.
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.includes(parsed.hostname)) return null;
  rewrite(parsed);
  return fetch(parsed); // sink: parsed
}

function kept_arguments_from_arrow(host: string) {
  // In sloppy mode this rewrites host.
  const reset = () => {
    arguments[0] = nextHost();
  };
  if (!ALLOWED_HOSTS.includes(host)) return null;
  reset();
  return fetch(host); // sink: host
}

function kept_direct_eval(host: string, code: string) {
  if (!ALLOWED_HOSTS.includes(host)) return null;
  eval(code);
  return fetch(host); // sink: host
}

const otherModes = ["fast", "slow"];
{
  const otherModes = [process.env.EXTRA_MODE];
}

function kept_module_block_redeclares(mode: string) {
  if (!otherModes.includes(mode)) return null;
  return fetch(mode); // sink: mode
}

function kept_exported_allowlist(host: string) {
  // Any importer may push to an exported array.
  if (!EXPORTED_HOSTS.includes(host)) return null;
  return fetch(host); // sink: host
}

function kept_local_shadows_allowlist(host: string, extra: string) {
  const shadowedHosts = [extra];
  if (!shadowedHosts.includes(host)) return null;
  return fetch(host); // sink: host
}

function kept_path_prefix_bare_separator(p: string) {
  // Every absolute path starts with a separator.
  if (!path.resolve(p).startsWith(path.sep)) return null;
  return fs.readFileSync(p); // sink: p
}

function kept_one_line_else(host: string) {
  if (ALLOWED_HOSTS.includes(host)) console.log(host); else fetch(host); // sink: host
}

function kept_else_reassigns(host: string, other: string) {
  if (!ALLOWED_HOSTS.includes(host)) return null;
  else host = other;
  return fetch(host); // sink: host
}

function kept_same_line_store(host: string, other: string) {
  if (!ALLOWED_HOSTS.includes(host)) return null; host = other;
  return fetch(host); // sink: host
}

function kept_class_field_store(host: string, other: string) {
  class Later {
    field = (host = other);
  }
  if (!ALLOWED_HOSTS.includes(host)) return null;
  new Later();
  return fetch(host); // sink: host
}

function kept_in_blocklist(host: string) {
  // A blocklist cannot name every bad host.
  if (BLOCKED_HOSTS.includes(host)) return null;
  return fetch(host); // sink: host
}

function kept_path_is_integer(fd: unknown) {
  // fs.readFileSync(3) reads file descriptor 3: a number is no path guard.
  if (!Number.isInteger(fd)) return null;
  return fs.readFileSync(fd); // sink: fd
}

function kept_path_typeof_number(fd: unknown) {
  if (typeof fd !== "number") throw new TypeError("fd");
  return fs.readFileSync(fd); // sink: fd
}

// A check on path.resolve(BASE_DIR, p) says nothing about p itself or about a path
// under another base.
const OTHER_DIR = "/srv/private";

function kept_path_resolve_base_raw_sink(p: string) {
  const full = path.resolve(BASE_DIR, p);
  if (!full.startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(p); // sink: p
}

function kept_path_resolve_base_other_base(p: string) {
  const full = path.resolve(BASE_DIR, p);
  if (!full.startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(path.join(OTHER_DIR, p)); // sink: path.join(OTHER_DIR, p)
}

function kept_path_inline_resolve_base_raw_sink(p: string) {
  if (!path.resolve(BASE_DIR, p).startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(p); // sink: p
}

// The reverse: a containment check on p itself says nothing about join(BASE_DIR, p).
function kept_path_resolve_checked_join_sink(p: string) {
  if (!path.resolve(p).startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(path.join(BASE_DIR, p)); // sink: path.join(BASE_DIR, p)
}

function guarded_path_regex_join_sink(p: string) {
  if (!/^[a-z]{1,20}$/.test(p)) throw new Error("bad name");
  return fs.readFileSync(path.join(BASE_DIR, p)); // sink: path.join(BASE_DIR, p)
}

// Near misses with no kept_* case above (test_foreign_near_miss): kept.

function kept_url_scheme_only(url: string) {
  // "https://169.254.169.254/" passes.
  if (new URL(url).protocol !== "https:") return null;
  return fetch(url); // sink: url
}

function kept_url_scheme_only_parsed(url: string) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  return fetch(url); // sink: url
}

function kept_path_prefix_decoded_sink(p: string) {
  // "/srv/data/%2e%2e/%2e%2e/etc/passwd" passes, and the sink decodes the "..".
  if (!path.resolve(p).startsWith(BASE_DIR + "/")) throw new Error("outside");
  return fs.readFileSync(decodeURIComponent(p)); // sink: decodeURIComponent(p)
}

function guarded_path_match_regex_literal(name: string) {
  if (!name.match(/^[\w.-]+$/)) return null;
  return fs.readFileSync(path.join(BASE_DIR, name)); // sink: path.join(BASE_DIR, name)
}

function kept_path_match_regex_unanchored(name: string) {
  if (!name.match(/[\w.-]+/)) return null;
  return fs.readFileSync(path.join(BASE_DIR, name)); // sink: path.join(BASE_DIR, name)
}

function kept_cmd_match_regex_multiline(name: string) {
  if (!name.match(/^a$/m)) return null;
  return exec("ls " + name); // sink: "ls " + name
}

function guarded_path_relative_inline(target: string) {
  const resolved = path.resolve(BASE_DIR, target);
  const rel = path.relative(BASE_DIR, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function guarded_path_relative_branch(target: string) {
  const resolved = path.resolve(BASE_DIR, target);
  const rel = path.relative(BASE_DIR, resolved);
  if (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel)) {
    return fs.readFileSync(resolved); // sink: resolved
  }
  return null;
}

function kept_path_relative_no_isabs(target: string) {
  const resolved = path.resolve(BASE_DIR, target);
  const rel = path.relative(BASE_DIR, resolved);
  if (rel.startsWith("..")) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_no_dotdot(target: string) {
  const resolved = path.resolve(BASE_DIR, target);
  const rel = path.relative(BASE_DIR, resolved);
  if (path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_join_sink(target: string) {
  const rel = path.relative(BASE_DIR, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(path.join(BASE_DIR, target)); // sink: path.join(BASE_DIR, target)
}

function kept_path_relative_bare_root(target: string) {
  const resolved = path.resolve("/", target);
  const rel = path.relative("/", resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function guarded_path_local_abs_prefix(target: string, dir: string) {
  const root = path.resolve(dir);
  const pref = root + path.sep;
  const resolved = path.resolve(root, target);
  if (!resolved.startsWith(pref)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function guarded_path_local_abs_prefix_or_root(target: string, dir: string) {
  const root = path.resolve(dir);
  const pref = root + path.sep;
  const resolved = path.resolve(root, target);
  if (!resolved.startsWith(pref) && resolved !== root) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_local_abs_no_sep(target: string, dir: string) {
  const root = path.resolve(dir);
  const resolved = path.resolve(root, target);
  if (!resolved.startsWith(root)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_local_non_abs_prefix(target: string, dir: string) {
  const pref = dir + path.sep;
  const resolved = path.resolve(dir, target);
  if (!resolved.startsWith(pref)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_local_prefix_or_other(target: string, dir: string, other: string) {
  const root = path.resolve(dir);
  const pref = root + path.sep;
  const resolved = path.resolve(root, target);
  if (!resolved.startsWith(pref) && resolved !== other) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function guarded_yoda_const_equals(mode: string) {
  if ("fast" !== mode && "slow" !== mode) return null;
  return exec("run --" + mode); // sink: "run --" + mode
}

function guarded_path_yoda_root_neq_resolved(target: string, dir: string) {
  const root = path.resolve(dir);
  const pref = root + path.sep;
  const resolved = path.resolve(root, target);
  if (!resolved.startsWith(pref) && root !== resolved) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function guarded_path_match_regex_const(name: string) {
  if (!name.match(NAME_RE)) return null;
  return fs.readFileSync(path.join(BASE_DIR, name)); // sink: path.join(BASE_DIR, name)
}

function kept_path_relative_sub_prefix(target: string) {
  const resolved = path.resolve(BASE_DIR, target);
  const rel = path.relative(BASE_DIR, resolved);
  if (rel === ".." || rel.startsWith("../sub/") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_double_dotdot(target: string) {
  const resolved = path.resolve(BASE_DIR, target);
  const rel = path.relative(BASE_DIR, resolved);
  if (rel === ".." || rel.startsWith("../../") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_local_bare_root(target: string) {
  const base = "/";
  const resolved = path.resolve(base, target);
  const rel = path.relative(base, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_local_prefix_or_different_base(target: string, dirA: string, dirB: string) {
  const rootA = path.resolve(dirA);
  const rootB = path.resolve(dirB);
  const prefA = rootA + path.sep;
  const resolved = path.resolve(rootA, target);
  if (!resolved.startsWith(prefA) && resolved !== rootB) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_inline_resolve_literal_collision(target: string) {
  const resolved = path.resolve("/srv/uploads", target);
  if (!resolved.startsWith(path.resolve("/srv/uploads") + path.sep) && resolved !== path.resolve("/etc/passwd")) {
    return null;
  }
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_inline_resolve_dir_collision(target: string, dir: string) {
  const resolved = path.resolve(dir, target);
  if (
    !resolved.startsWith(path.resolve(dir, "uploads") + path.sep) &&
    resolved !== path.resolve(dir, "..", "..", "etc", "passwd")
  ) {
    return null;
  }
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_posix_wrong_sep(target: string) {
  const resolved = path.resolve(BASE_DIR, target);
  const rel = path.relative(BASE_DIR, resolved);
  if (rel === ".." || rel.startsWith("..\\") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_win32_wrong_sep(target: string) {
  const resolved = path.win32.resolve(BASE_DIR, target);
  const rel = path.win32.relative(BASE_DIR, resolved);
  if (rel === ".." || rel.startsWith("../") || path.win32.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_win32_posix_isabs(target: string) {
  const resolved = path.win32.resolve(BASE_DIR, target);
  const rel = path.win32.relative(BASE_DIR, resolved);
  if (rel.startsWith("..") || path.posix.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_resolved_root(target: string) {
  const base = path.resolve("/");
  const resolved = path.resolve(base, target);
  const rel = path.relative(base, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_aliased_root(target: string) {
  const r = "/";
  const base = r;
  const resolved = path.resolve(base, target);
  const rel = path.relative(base, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}

function kept_path_relative_branch_root(target: string, flag: boolean) {
  let base = "/srv/data";
  if (flag) base = "/";
  const resolved = path.resolve(base, target);
  const rel = path.relative(base, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return fs.readFileSync(resolved); // sink: resolved
}
