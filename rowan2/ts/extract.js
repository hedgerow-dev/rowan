// Call edges and per-file offset tables for TypeScript and JavaScript, from the
// TypeScript compiler API. Run on Node by rowan2.resolve_ts, which feeds it JSON on
// stdin: {"root": dir, "files": [repo-relative POSIX paths], "typescript": typescript.js}.
// It prints one JSON document: {"version", "files": [per-file tables], "edges": [...]}.
//
// The compiler resolves imports, class members and typed receivers; this file only walks
// the syntax tree, asks the checker where each call's name is declared, and reports
// positions as UTF-8 byte offsets (what Opengrep reports) and 1-based line / code-point
// column (what rowan2.resolve_py.CallEdge carries). Nothing in the scanned repo is run:
// the compiler reads source and JSON config only.
"use strict";

const fs = require("fs");
const path = require("path");

const input = JSON.parse(fs.readFileSync(0, "utf8"));
const ts = require(input.typescript);
const root = input.root;

// Compiler options: the repo's root tsconfig.json or jsconfig.json for path aliases and
// module settings when there is one, otherwise permissive defaults. A few settings are
// forced so that nothing is emitted or written and JavaScript is included.
function compilerOptions() {
  let options = {
    allowJs: true,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    target: ts.ScriptTarget.ES2022,
    jsx: ts.JsxEmit.Preserve,
    resolveJsonModule: true,
    esModuleInterop: true,
  };
  for (const name of ["tsconfig.json", "jsconfig.json"]) {
    const file = path.join(root, name);
    if (!fs.existsSync(file)) continue;
    const read = ts.readConfigFile(file, ts.sys.readFile);
    if (read.config === undefined) break;
    const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, root, undefined, file);
    options = { ...options, ...parsed.options };
    break;
  }
  for (const key of [
    "composite", "incremental", "tsBuildInfoFile", "declaration", "declarationMap",
    "sourceMap", "outDir", "outFile", "rootDir", "plugins", "noEmitOnError",
  ]) {
    delete options[key];
  }
  return { ...options, allowJs: true, checkJs: false, noEmit: true, skipLibCheck: true };
}

const rootNames = input.files.map((f) => path.join(root, f));
const options = compilerOptions();
const host = ts.createCompilerHost(options, true);
host.getCurrentDirectory = () => root;
host.writeFile = () => {};
const program = ts.createProgram({ rootNames, options, host });
const checker = program.getTypeChecker();

function moduleName(rel) {
  return rel.replace(/\.[^./]+$/, "").split("/").join(".");
}

// A library file's dotted module: `@types/node/child_process` style for node_modules,
// `lib.es5` for the compiler's own declarations, else the file's basename.
function libraryModule(fileName) {
  const parts = fileName.split("/");
  const i = parts.lastIndexOf("node_modules");
  const tail = i >= 0 ? parts.slice(i + 1) : parts.slice(-1);
  const last = tail[tail.length - 1].replace(/\.d\.[cm]?ts$|\.[^.]+$/, "");
  return [...tail.slice(0, -1), last].join("/");
}

// ---------------------------------------------------------------------------
// Positions
// ---------------------------------------------------------------------------

class Offsets {
  constructor(sf) {
    this.sf = sf;
    const text = sf.text;
    this.ascii = Buffer.byteLength(text, "utf8") === text.length;
    this.bytes = null;
    if (!this.ascii) {
      // UTF-16 index -> UTF-8 byte offset
      const table = new Int32Array(text.length + 1);
      let n = 0;
      for (let i = 0; i < text.length; i++) {
        table[i] = n;
        const code = text.charCodeAt(i);
        if (code < 0x80) n += 1;
        else if (code < 0x800) n += 2;
        else if (code >= 0xd800 && code < 0xdc00) {
          n += 4; // the pair's low half adds nothing
          table[++i] = n;
        } else n += 3;
      }
      table[text.length] = n;
      this.bytes = table;
    }
  }

  byte(pos) {
    return this.ascii ? pos : this.bytes[pos];
  }

  // (1-based line, 0-based code-point column)
  lineCol(pos) {
    const lc = this.sf.getLineAndCharacterOfPosition(pos);
    let col = lc.character;
    if (!this.ascii) {
      const line = this.sf.text.slice(pos - lc.character, pos);
      col = Array.from(line).length;
    }
    return [lc.line + 1, col];
  }
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

function propertyName(name) {
  if (name === undefined) return null;
  if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name)) return name.text;
  if (ts.isStringLiteral(name) || ts.isNumericLiteral(name)) return name.text;
  return null; // a computed name
}

// The name a function-like declaration is known by, or null when it has none.
function functionName(node) {
  if (ts.isConstructorDeclaration(node)) return "constructor";
  if (node.name !== undefined) return propertyName(node.name);
  if (ts.isFunctionDeclaration(node)) return "default"; // export default function () {}
  const parent = node.parent;
  if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
  if (ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent)) {
    return propertyName(parent.name);
  }
  if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    const left = parent.left;
    if (ts.isIdentifier(left)) return left.text;
    if (ts.isPropertyAccessExpression(left)) return left.name.text;
  }
  if (ts.isExportAssignment(parent)) return "default";
  return null;
}

// The function-like declaration a symbol's declaration stands for, or null.
function functionTarget(decl) {
  if (isFunctionLike(decl)) return decl;
  if (ts.isClassDeclaration(decl) || ts.isClassExpression(decl)) return decl;
  if (
    (ts.isVariableDeclaration(decl) || ts.isPropertyAssignment(decl) || ts.isPropertyDeclaration(decl)) &&
    decl.initializer !== undefined
  ) {
    const init = unwrap(decl.initializer);
    if (isFunctionLike(init) || ts.isClassExpression(init)) return init;
  }
  return null;
}

function unwrap(expr) {
  while (
    ts.isParenthesizedExpression(expr) ||
    ts.isNonNullExpression(expr) ||
    ts.isAsExpression(expr) ||
    ts.isTypeAssertionExpression(expr) ||
    ts.isSatisfiesExpression(expr)
  ) {
    expr = expr.expression;
  }
  return expr;
}

// ---------------------------------------------------------------------------
// Per-file tables and call sites
// ---------------------------------------------------------------------------

const files = [];
const sites = []; // {fileRel, table, node, token, caller, line, col}
const declared = new Map(); // function-like node -> {file, qualname, line}
const classes = new Map(); // class node -> {file, qualname, line} of its implicit constructor
const byName = new Map(); // name -> [declared entries], for the name-match fallback

for (const rel of input.files) {
  const sf = program.getSourceFile(path.join(root, rel));
  if (sf === undefined) continue;
  const off = new Offsets(sf);
  const module = moduleName(rel);
  const table = { file: rel, funcs: [], params: [], calls: [], returns: [], spans: [] };
  const used = new Set(); // qualnames in this file
  files.push(table);

  function qualify(stack, name) {
    let q = [module, ...stack.map((s) => s.name), name].join(".");
    let n = 1;
    while (used.has(q)) q = `${[module, ...stack.map((s) => s.name), name].join(".")}#${++n}`;
    used.add(q);
    return q;
  }

  function enterFunction(node, stack) {
    const [line, col] = off.lineCol(node.getStart(sf));
    const name = functionName(node) ?? `fn@${line}:${col}`;
    const qualname = qualify(stack, name);
    const cls = stack.length && !stack[stack.length - 1].isFunction ? stack[stack.length - 1].name : null;
    const params = [];
    for (const p of node.parameters) {
      if (ts.isIdentifier(p.name) && p.name.text === "this") continue;
      const pname = ts.isIdentifier(p.name) ? p.name.text : p.name.getText(sf);
      params.push(pname);
      const start = p.dotDotDotToken ? p.dotDotDotToken.getStart(sf) : p.name.getStart(sf);
      table.params.push([off.byte(start), qualname, pname]);
    }
    table.funcs.push([qualname, name, line, cls, params]);
    table.spans.push([off.byte(node.getStart(sf)), off.byte(node.getEnd()), qualname]);
    const entry = { file: rel, qualname, line };
    declared.set(node, entry);
    if (functionName(node) !== null) {
      if (!byName.has(name)) byName.set(name, []);
      byName.get(name).push(entry);
    }
    return { name, isFunction: true, qualname };
  }

  function innermostFunction(stack) {
    for (let i = stack.length - 1; i >= 0; i--) if (stack[i].isFunction) return stack[i].qualname;
    return null;
  }

  function addReturn(expr, stack) {
    const caller = innermostFunction(stack);
    if (caller === null) return;
    while (ts.isParenthesizedExpression(expr)) expr = expr.expression;
    table.returns.push([off.byte(expr.getStart(sf)), off.byte(expr.getEnd()), caller]);
  }

  function addCall(node, stack) {
    const callee = unwrap(node.expression);
    let token = null;
    let receiver = null;
    if (ts.isIdentifier(callee)) token = callee;
    else if (ts.isPropertyAccessExpression(callee)) {
      token = callee.name;
      if (ts.isIdentifier(callee.expression)) receiver = callee.expression.text;
      else if (callee.expression.kind === ts.SyntaxKind.ThisKeyword) receiver = "this";
    }
    const args = [];
    let star = false;
    for (const a of node.arguments ?? []) {
      if (ts.isSpreadElement(a)) {
        args.push(null);
        star = true;
      } else args.push([off.byte(a.getStart(sf)), off.byte(a.getEnd())]);
    }
    let key;
    if (token !== null) key = off.lineCol(token.getStart(sf));
    else key = off.lineCol(callee.getStart(sf));
    const tokenText = token === null ? null : token.text;
    table.calls.push([
      off.byte(node.getStart(sf)), off.byte(node.getEnd()), key[0], key[1], tokenText, receiver, args, star,
    ]);
    const caller = innermostFunction(stack);
    if (caller !== null) {
      sites.push({ rel, node, token, caller, line: key[0], col: key[1], ctor: ts.isNewExpression(node) });
    }
  }

  function visit(node, stack) {
    if (isFunctionLike(node) && node.body !== undefined) {
      const frame = enterFunction(node, stack);
      // decorators, default values and the parameter list belong to the enclosing scope
      for (const p of node.parameters) p.forEachChild((c) => visit(c, stack));
      const inner = [...stack, frame];
      if (ts.isArrowFunction(node) && !ts.isBlock(node.body)) addReturn(node.body, inner);
      visit(node.body, inner);
      return;
    }
    if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
      const name = node.name !== undefined ? node.name.text : (functionName(node) ?? "default");
      const [line] = off.lineCol(node.getStart(sf));
      classes.set(node, { file: rel, qualname: [module, ...stack.map((s) => s.name), name, "constructor"].join("."), line });
      node.forEachChild((c) => {
        if (c === node.name) return;
        if (ts.isHeritageClause(c) || ts.isDecorator(c)) visit(c, stack);
        else visit(c, [...stack, { name, isFunction: false, qualname: null }]);
      });
      return;
    }
    if (ts.isReturnStatement(node) && node.expression !== undefined) addReturn(node.expression, stack);
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) addCall(node, stack);
    node.forEachChild((c) => visit(c, stack));
  }

  sf.forEachChild((c) => visit(c, []));
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

// Where a declaration is: a repo entry, a library target, or null for something that
// is not a function (a parameter, a plain variable, an interface member).
function target(decl, name, ctor) {
  let fn = functionTarget(decl);
  if (fn === null) return null;
  if (ts.isClassDeclaration(fn) || ts.isClassExpression(fn)) {
    if (!ctor) return null; // a call on a class that is not `new`
    const init = fn.members.find((m) => ts.isConstructorDeclaration(m) && m.body !== undefined);
    if (init !== undefined) fn = init;
    else {
      const known = classes.get(fn);
      if (known !== undefined) return { ...known, inRepo: true };
      const sf = fn.getSourceFile();
      const [line] = new Offsets(sf).lineCol(fn.getStart(sf));
      const cls = fn.name !== undefined ? fn.name.text : "default";
      return { file: null, qualname: `${libraryModule(sf.fileName)}.${cls}.constructor`, line, inRepo: false };
    }
  }
  if (fn.body === undefined) return null; // an overload signature or an abstract method
  const known = declared.get(fn);
  if (known !== undefined) return { ...known, inRepo: true };
  const sf = fn.getSourceFile();
  const [line] = new Offsets(sf).lineCol(fn.getStart(sf));
  const qual = functionName(fn) ?? name;
  return { file: null, qualname: `${libraryModule(sf.fileName)}.${qual}`, line, inRepo: false };
}

function resolve(site) {
  const node = site.node;
  const name = site.token.text;
  let sym = checker.getSymbolAtLocation(site.token);
  if (sym !== undefined && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  const decls = sym !== undefined && sym.declarations !== undefined ? sym.declarations : [];
  const found = [];
  let answered = false; // a declaration that is not a function is still an answer
  for (const d of decls) {
    const t = target(d, name, site.ctor);
    if (t === null) answered = true;
    else if (!found.some((f) => f.file === t.file && f.qualname === t.qualname && f.line === t.line)) found.push(t);
  }
  if (found.length === 0 && !answered) {
    const sig = checker.getResolvedSignature(node);
    if (sig !== undefined && sig.declaration !== undefined && isFunctionLike(sig.declaration)) {
      const t = target(sig.declaration, name, site.ctor);
      if (t !== null) found.push(t);
    }
  }
  const repo = found.filter((t) => t.inRepo);
  if (repo.length) return [repo, "type-resolved"];
  if (found.length) return [found.slice(0, 1), "type-resolved"];
  if (answered) return [[], "unresolved"];
  // Nothing known: the receiver is `any` or the import did not resolve. One repo
  // function or method by that name is taken to be the target, as a guess.
  const candidates = byName.get(name) ?? [];
  if (candidates.length === 1) return [[{ ...candidates[0], inRepo: true }], "name-match"];
  return [[], "unresolved"];
}

const edges = [];
for (const site of sites) {
  const at = [site.caller, site.rel, site.line, site.col];
  const [targets, how] = site.token === null ? [[], "unresolved"] : resolve(site);
  for (const t of targets) edges.push([...at, t.qualname, t.file, t.line, how]);
  if (targets.length === 0) edges.push([...at, null, null, null, "unresolved"]);
}
edges.sort((a, b) =>
  a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : a[2] - b[2] || a[3] - b[3] ||
  ((a[4] ?? "") < (b[4] ?? "") ? -1 : (a[4] ?? "") > (b[4] ?? "") ? 1 : 0) ||
  (a[7] < b[7] ? -1 : a[7] > b[7] ? 1 : 0)
);

process.stdout.write(JSON.stringify({ version: ts.version, files, edges }));
