// Guard cases for validation done in a small repo helper, the counterpart of
// helper_cases.py. Each guarded_* function must be suppressed and each kept_*
// must be kept. The helper is found through the resolver's call edges. Never
// compiled; the names it calls do not need to exist.

import * as path from "path";
import { libUnchecked, libValidName } from "./helpers_lib";

const HELPER_HOSTS = ["a.example", "b.example"];
const HELPER_BLOCKED = ["evil.example"];
const HELPER_NAME_RE = /^[a-z]{1,20}$/;
const HELPER_BASE = "/srv/data";

function validName(name: string): boolean {
  if (!HELPER_NAME_RE.test(name)) {
    return false;
  }
  return true;
}

const isAllowedHost = (host: string) => HELPER_HOSTS.includes(host);

function insideBase(p: string): boolean {
  const full = path.resolve(p);
  if (!full.startsWith(HELPER_BASE + path.sep)) return false;
  return true;
}

function joinedInsideBase(p: string): boolean {
  const full = path.join(HELPER_BASE, p);
  return full.startsWith(HELPER_BASE + path.sep);
}

function trueOnUncheckedPath(name: string): boolean {
  if (!HELPER_NAME_RE.test(name)) {
    return true;
  }
  return true;
}

function earlyTrue(name: string, trusted: boolean): boolean {
  if (trusted) return true;
  return HELPER_NAME_RE.test(name);
}

function checksSecond(first: string, second: string): boolean {
  return HELPER_NAME_RE.test(second);
}

function suffixOnly(p: string): boolean {
  return p.endsWith(".txt");
}

function notBlocked(host: string): boolean {
  if (HELPER_BLOCKED.includes(host)) return false;
  return true;
}

function rebound(name: string): boolean {
  name = "fixed";
  return HELPER_NAME_RE.test(name);
}

async function asyncValid(name: string): Promise<boolean> {
  return HELPER_NAME_RE.test(name);
}

function replaced(name: string): boolean {
  return HELPER_NAME_RE.test(name);
}
replaced = (name: string) => true;

class Checker {
  isName(name: string): boolean {
    return HELPER_NAME_RE.test(name);
  }
}

function guarded_cmd_helper_exit(name: string) {
  if (!validName(name)) {
    throw new Error("bad name");
  }
  return exec("ls " + name); // sink: "ls " + name
}

function guarded_helper_arrow(host: string) {
  if (!isAllowedHost(host)) return null;
  return fetch(host); // sink: host
}

function guarded_helper_url_host(target: string) {
  if (!isAllowedHost(new URL(target).hostname)) return null;
  return fetch(target); // sink: target
}

function guarded_path_helper_resolve(p: string) {
  if (!insideBase(p)) return null;
  return readFileSync(p); // sink: p
}

function guarded_helper_branch(host: string) {
  if (isAllowedHost(host)) {
    return fetch(host); // sink: host
  }
  return null;
}

function guarded_cmd_helper_flag(name: string) {
  const ok = validName(name);
  if (!ok) return;
  return exec("ls " + name); // sink: "ls " + name
}

function guarded_cmd_helper_imported(name: string) {
  if (!libValidName(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_true_on_unchecked_path(name: string) {
  if (!trueOnUncheckedPath(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_early_true(name: string, trusted: boolean) {
  if (!earlyTrue(name, trusted)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_other_parameter(name: string) {
  if (!checksSecond(name, "fixed")) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_path_helper_endswith(p: string) {
  if (!suffixOnly(p)) return null;
  return readFileSync(p); // sink: p
}

function kept_helper_blocklist(host: string) {
  if (!notBlocked(host)) return null;
  return fetch(host); // sink: host
}

function kept_cmd_helper_rebinds_parameter(name: string) {
  if (!rebound(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_unresolved(name: string) {
  if (!unknownValidator(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_async(name: string) {
  // Without await the call is a promise, which is always true.
  if (!asyncValid(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_flag_rebound(name: string) {
  const ok = validName(name);
  name = name + ";";
  if (!ok) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_imported_unchecked(name: string) {
  if (!libUnchecked(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_reassigned(name: string) {
  if (!replaced(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_cmd_helper_method(name: string, checker: Checker) {
  // A subclass may override the method.
  if (!checker.isName(name)) return;
  return exec("ls " + name); // sink: "ls " + name
}

function kept_path_helper_checks_a_join(p: string) {
  // path.join(HELPER_BASE, "/etc/passwd") is under HELPER_BASE; p is not.
  if (!joinedInsideBase(p)) return null;
  return readFileSync(p); // sink: p
}

function isUnder(base: string, target: string): boolean {
  const rel = path.relative(base, target);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

function guarded_path_helper_relative(target: string) {
  if (!isUnder(HELPER_BASE, target)) return null;
  return readFileSync(target); // sink: target
}

function isUnderDerived(base: string, target: string): boolean {
  const root = path.resolve(base);
  const rel = path.relative(root, target);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

function isUnderPrefix(base: string, target: string): boolean {
  const root = path.resolve(base);
  const pref = root + path.sep;
  const full = path.resolve(target);
  return full.startsWith(pref) || full === root;
}

function isUnderInlineAlias(dir: string, target: string): boolean {
  const d = dir;
  return path.resolve(target).startsWith(path.resolve(d) + path.sep);
}

function isUnderDestructured(opts: { x: string; base: string }, target: string): boolean {
  const { x, base } = opts;
  const rel = path.relative(base, target);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

function isUnderBranchBase(base: string, target: string): boolean {
  let dir = "/srv/data";
  if (base) dir = base;
  const rel = path.relative(dir, target);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

function kept_path_helper_tainted_base(dir: string) {
  const resolved = path.resolve(dir, "a.txt");
  if (!isUnder(dir, resolved)) return null;
  return readFileSync(resolved); // sink: resolved
}

function kept_path_helper_resolved_tainted_base(dir: string) {
  const resolved = path.resolve(dir, "a.txt");
  if (!isUnder(path.resolve(dir, "sub"), resolved)) return null;
  return readFileSync(resolved); // sink: resolved
}

function kept_path_helper_bare_root_base(target: string) {
  if (!isUnder("/", target)) return null;
  return readFileSync(target); // sink: target
}

function kept_path_helper_resolve_bare_root_base(target: string) {
  if (!isUnder(path.resolve("/"), target)) return null;
  return readFileSync(target); // sink: target
}

function kept_path_helper_derived_tainted_base(dir: string) {
  const resolved = path.resolve(dir, "a.txt");
  if (!isUnderDerived(dir, resolved)) return null;
  return readFileSync(resolved); // sink: resolved
}

function kept_path_helper_prefix_tainted_base(dir: string) {
  const resolved = path.resolve(dir, "a.txt");
  if (!isUnderPrefix(dir, resolved)) return null;
  return readFileSync(resolved); // sink: resolved
}

function kept_path_helper_inline_alias_tainted_base(dir: string) {
  const resolved = path.resolve(dir, "a.txt");
  if (!isUnderInlineAlias(dir, resolved)) return null;
  return readFileSync(resolved); // sink: resolved
}

function kept_path_helper_destructured_tainted_base(dir: string) {
  const resolved = path.resolve(dir, "a.txt");
  if (!isUnderDestructured({ x: "a", base: dir }, resolved)) return null;
  return readFileSync(resolved); // sink: resolved
}

function kept_path_helper_branch_tainted_base(dir: string) {
  const resolved = path.resolve(dir, "a.txt");
  if (!isUnderBranchBase(dir, resolved)) return null;
  return readFileSync(resolved); // sink: resolved
}
