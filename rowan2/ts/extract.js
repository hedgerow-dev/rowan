// Call edges and per-file offset tables for TypeScript and JavaScript, from the
// TypeScript compiler API. Run on Node by rowan2.resolve_ts, which feeds it JSON on
// stdin: {"root": dir, "files": [repo-relative POSIX paths], "typescript": typescript.js}.
// It prints one JSON document: {"version", "files": [per-file tables], "edges": [...],
// "touched": [paths read or probed], "listed": [directories listed]}.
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

// ---------------------------------------------------------------------------
// Guard mode. With {"mode": "guards"} the files are only parsed, with no program
// or checker, and the output is {file: form or null}: the language-neutral form
// of each function that rowan2.guards checks for early-exit guards (described
// there). A file with a syntax error gets null, so its findings are all kept.
// Constants are resolved here: a module-level `const` that no function declares
// again, and for a collection or regex, one the file only reads.
// ---------------------------------------------------------------------------

// Calls whose result is a path with `..` collapsed; the first group also when
// they are handed the value alone, so the result names the same file.
const GUARD_COLLAPSE_ONE = new Set([
  "path.resolve", "path.normalize", "path.join", "path.posix.resolve", "path.posix.normalize",
  "path.posix.join", "fs.realpathSync", "fs.realpathSync.native", "realpathSync",
]);
const GUARD_COLLAPSE = new Set([
  ...GUARD_COLLAPSE_ONE, "fs.promises.realpath", "fsp.realpath", "realpath",
]);
const GUARD_ABSOLUTE = new Set([
  "path.resolve", "path.posix.resolve", "fs.realpathSync", "fs.realpathSync.native",
  "realpathSync", "fs.promises.realpath", "fsp.realpath", "realpath",
]);
const GUARD_VALIDATOR_CALL_RE = /^(?:validate|check|verify|assert|sanitize|ensure|guard)(?:[A-Z_]|$)/;
const GUARD_RELATIVE = new Set(["path.relative", "path.posix.relative", "path.win32.relative"]);
const GUARD_IS_ABS = new Set(["path.isAbsolute", "path.posix.isAbsolute", "path.win32.isAbsolute"]);
const HTTP_ROUTING_KEYS = new Set([
  "host", "hostname", "port", "socketPath", "protocol", "href", "lookup",
  "createConnection", "agent", "defaultPort", "url", "baseURL",
]);
// The reads a constant collection or regex may get; anything else may change it.
const GUARD_COLL_READS = new Set(["includes", "has", "indexOf", "length", "size"]);
const GUARD_REGEX_READS = new Set(["test", "exec", "source", "flags"]);
const GUARD_NUMBER_TYPES = new Set(["number", "bigint", "boolean"]);

function parseFacts(files, fn) {
  const out = {};
  for (const rel of files) {
    const file = path.join(root, rel);
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      out[rel] = null;
      continue;
    }
    try {
      const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, guardScriptKind(rel));
      out[rel] = sf.parseDiagnostics.length ? null : fn(sf);
    } catch {
      out[rel] = null;
    }
  }
  return out;
}

function guardFacts(files) {
  return parseFacts(files, guardFile);
}

function guardScriptKind(rel) {
  if (/\.tsx$/.test(rel)) return ts.ScriptKind.TSX;
  if (/\.jsx$/.test(rel)) return ts.ScriptKind.JSX;
  if (/\.[cm]?js$/.test(rel)) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function bindingNames(name) {
  if (ts.isIdentifier(name)) return [name.text];
  if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
    return name.elements.flatMap((e) => (ts.isOmittedExpression(e) ? [] : bindingNames(e.name)));
  }
  return [];
}

// The name an assignment target writes: x for x, x.f, x[i]; every identifier in
// a destructuring target.
function targetNames(expr) {
  expr = unwrap(expr);
  while (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) expr = unwrap(expr.expression);
  if (ts.isIdentifier(expr)) return [expr.text];
  if (ts.isObjectLiteralExpression(expr) || ts.isArrayLiteralExpression(expr)) {
    const names = [];
    const walk = (n) => {
      if (ts.isIdentifier(n)) names.push(n.text);
      n.forEachChild(walk);
    };
    walk(expr);
    return names;
  }
  return [];
}

function isAssignment(node) {
  return (
    ts.isBinaryExpression(node) &&
    node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
    node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
  );
}

function calleeText(call) {
  return call.expression.getText().replace(/\s+/g, "");
}

function guardFile(sf) {
  const lineOf = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const endOf = (n) => sf.getLineAndCharacterOfPosition(n.getEnd()).line + 1;
  // (1-based line, 0-based code-point column), as Offsets.lineCol gives a call edge.
  const tokenAt = (n) => {
    const pos = n.getStart(sf);
    const lc = sf.getLineAndCharacterOfPosition(pos);
    return [lc.line + 1, Array.from(sf.text.slice(pos - lc.character, pos)).length];
  };

  const consts = new Map(); // module-level const -> string value, or null
  const colls = new Set(); // module-level consts holding an array or Set of literals
  const constObjLits = new Set(); // module-level consts holding plain literal objects/arrays
  const constObjLitPos = new Map(); // constObjLit name -> declaration pos
  const derivedColls = new Map(); // coll name -> { obj, pos }
  const regexes = new Map(); // module-level consts holding a regex literal -> [pattern, flags]
  // Each module-level const's initializer, so a base built from constants when the module
  // loads (`const PREFIX = ROOT + path.sep`) is read through like a literal.
  const constInits = new Map();
  const httpModules = new Set();
  const fsPromisesModules = new Set();
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier)) {
      const mod = st.moduleSpecifier.text;
      const clause = st.importClause;
      if (/^(?:node:)?https?$/.test(mod)) {
        if (clause?.name) httpModules.add(clause.name.text);
        if (clause?.namedBindings && ts.isNamespaceImport(clause.namedBindings)) httpModules.add(clause.namedBindings.name.text);
        continue;
      }
      if (/^(?:node:)?fs\/promises$/.test(mod)) {
        if (clause?.name) fsPromisesModules.add(clause.name.text);
        if (clause?.namedBindings && ts.isNamespaceImport(clause.namedBindings)) fsPromisesModules.add(clause.namedBindings.name.text);
        continue;
      }
      if (/^(?:node:)?fs$/.test(mod) && clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const el of clause.namedBindings.elements) {
          const orig = el.propertyName ? el.propertyName.text : el.name.text;
          if (orig === "promises") fsPromisesModules.add(el.name.text);
        }
        continue;
      }
    }
    if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue;
    for (const d of st.declarationList.declarations) {
      if (d.initializer && ts.isCallExpression(unwrap(d.initializer))) {
        const call = unwrap(d.initializer);
        if (ts.isIdentifier(call.expression) && call.expression.text === "require" && call.arguments.length === 1) {
          const mod = literalString(unwrap(call.arguments[0]));
          if (ts.isIdentifier(d.name) && mod && /^(?:node:)?https?$/.test(mod)) httpModules.add(d.name.text);
          if (ts.isIdentifier(d.name) && mod && /^(?:node:)?fs\/promises$/.test(mod)) fsPromisesModules.add(d.name.text);
          if (ts.isObjectBindingPattern(d.name) && mod && /^(?:node:)?fs$/.test(mod)) {
            for (const el of d.name.elements) {
              const orig = el.propertyName ? el.propertyName.getText(sf) : el.name.getText(sf);
              if (orig === "promises" && ts.isIdentifier(el.name)) fsPromisesModules.add(el.name.text);
            }
          }
        }
      }
    }
    // An exported array, Set or regex can be changed by any importer.
    // Record literal-object consts even when exported so an unexported
    // derived Set/array initialized synchronously at module load can read them.
    const exported = (st.modifiers ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    for (const d of st.declarationList.declarations) {
      if (!ts.isIdentifier(d.name) || d.initializer === undefined) continue;
      const init = unwrap(d.initializer);
      consts.set(d.name.text, literalString(init));
      constInits.set(d.name.text, init);
      if (literalObj(init)) {
        constObjLits.add(d.name.text);
        constObjLitPos.set(d.name.text, d.pos);
      }
      if (exported) continue;
      const derived = literalCollectionObjRef(init);
      if (literalCollection(init)) {
        colls.add(d.name.text);
      } else if (derived !== null) {
        colls.add(d.name.text);
        derivedColls.set(d.name.text, { obj: derived, pos: d.pos });
      }
      if (ts.isRegularExpressionLiteral(init)) regexes.set(d.name.text, splitRegex(init.text));
    }
  }

  const scopes = new Map(); // outermost function -> every name declared in it
  function scopeOf(top) {
    if (!scopes.has(top)) {
      const names = new Set();
      const walk = (n) => {
        if (isFunctionLike(n)) for (const p of n.parameters) bindingNames(p.name).forEach((x) => names.add(x));
        if (ts.isVariableDeclaration(n)) bindingNames(n.name).forEach((x) => names.add(x));
        if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name) names.add(n.name.text);
        n.forEachChild(walk);
      };
      walk(top);
      scopes.set(top, names);
    }
    return scopes.get(top);
  }
  function outermost(node) {
    let top = null;
    for (let n = node; n !== undefined; n = n.parent) if (isFunctionLike(n)) top = n;
    return top;
  }

  // A module-level name declared again outside any function (in a block) is
  // not the constant either.
  const outside = new Map();
  const visitDecls = (n) => {
    if (isFunctionLike(n)) return;
    if (ts.isVariableDeclaration(n)) {
      for (const x of bindingNames(n.name)) outside.set(x, (outside.get(x) ?? 0) + 1);
    }
    n.forEachChild(visitDecls);
  };
  sf.forEachChild(visitDecls);
  for (const [name, count] of outside) {
    if (count > 1) {
      consts.delete(name);
      colls.delete(name);
      constObjLits.delete(name);
      constObjLitPos.delete(name);
      derivedColls.delete(name);
      regexes.delete(name);
      httpModules.delete(name);
    }
  }

  // A collection, literal object or regex the file uses other than by reading
  // it is not a constant: written, handed to a call, copied, or declared again
  // (a local of the same name hides which one a use means).
  const isArrayFromArg = (n, parent) =>
    ts.isCallExpression(parent) &&
    parent.arguments.length === 1 &&
    parent.arguments[0] === n &&
    calleeText(parent) === "Array.from";
  const isArraySpread = (n, parent) =>
    ts.isSpreadElement(parent) &&
    parent.expression === n &&
    parent.parent &&
    ts.isArrayLiteralExpression(parent.parent);
  const MUTATING_METHODS = new Set([
    "push", "pop", "shift", "unshift", "splice", "sort", "reverse",
    "fill", "copyWithin", "set", "delete", "clear",
  ]);
  const SAFE_CHAIN_METHODS = new Set([
    "flat", "map", "filter", "join", "slice", "concat", "reduce",
    "every", "some", "includes", "indexOf", "find",
  ]);
  const SAFE_PRIMITIVE_TERMINALS = new Set(["join", "every", "some", "includes", "indexOf"]);
  const SAFE_CALLBACK_METHODS = new Set([
    "join", "map", "filter", "slice", "concat", "flat", "includes",
    "indexOf", "find", "every", "some", "reduce", "toLowerCase",
    "toUpperCase", "trim", "startsWith", "endsWith", "replace", "split", "toString",
  ]);
  const isPureCallback = (fnNode) => {
    if (!isFunctionLike(fnNode) || !fnNode.body) return false;
    let pure = true;
    const walkCb = (x) => {
      if (!pure) return;
      if (isAssignment(x) || ts.isDeleteExpression(x)) {
        pure = false;
        return;
      }
      if (
        (ts.isPrefixUnaryExpression(x) || ts.isPostfixUnaryExpression(x)) &&
        (x.operator === ts.SyntaxKind.PlusPlusToken || x.operator === ts.SyntaxKind.MinusMinusToken)
      ) {
        pure = false;
        return;
      }
      if (ts.isCallExpression(x)) {
        if (!ts.isPropertyAccessExpression(x.expression)) {
          pure = false;
          return;
        }
        const mName = x.expression.name.text;
        if (MUTATING_METHODS.has(mName) || !SAFE_CALLBACK_METHODS.has(mName)) {
          pure = false;
          return;
        }
      }
      x.forEachChild(walkCb);
    };
    walkCb(fnNode.body);
    return pure;
  };
  const isTypeWrapper = (node) =>
    ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) ||
    ts.isNonNullExpression(node) ||
    (ts.isSatisfiesExpression && ts.isSatisfiesExpression(node));
  const isPureObjRead = (n, parent) => {
    if (!ts.isCallExpression(parent) || parent.arguments.length !== 1 || parent.arguments[0] !== n) {
      return false;
    }
    const fn = calleeText(parent);
    if (fn === "Object.keys") return true;
    if (fn !== "Object.values" && fn !== "Object.entries") return false;
    let cur = parent;
    let lastTerminal = null;
    while (cur.parent) {
      const p = cur.parent;
      if (isTypeWrapper(p)) {
        cur = p;
        continue;
      }
      if (ts.isPropertyAccessExpression(p) && p.expression === cur) {
        const name = p.name.text;
        if (name === "length") {
          lastTerminal = "length";
          return true;
        }
        if (SAFE_CHAIN_METHODS.has(name) && p.parent && ts.isCallExpression(p.parent) && p.parent.expression === p) {
          for (const arg of p.parent.arguments) {
            const u = unwrap(arg);
            if (isFunctionLike(u)) {
              if (!isPureCallback(u)) return false;
            } else if (!isLitScalar(u) && !ts.isNumericLiteral(u)) {
              return false;
            }
          }
          lastTerminal = name;
          cur = p.parent;
          if (SAFE_PRIMITIVE_TERMINALS.has(name)) return true;
          continue;
        }
        return false;
      }
      if (
        ts.isNewExpression(p) &&
        ts.isIdentifier(p.expression) &&
        p.expression.text === "Set" &&
        p.arguments &&
        p.arguments.length === 1 &&
        p.arguments[0] === cur
      ) {
        return lastTerminal === "flat" || lastTerminal === "map" || lastTerminal === "filter";
      }
      return false;
    }
    return false;
  };

  const visitUses = (n) => {
    if (ts.isIdentifier(n) && (colls.has(n.text) || regexes.has(n.text) || constObjLits.has(n.text))) {
      const parent = n.parent;
      const declaration = ts.isVariableDeclaration(parent) && parent.name === n && outermost(n) === null;
      if (!declaration) {
        if (colls.has(n.text) || regexes.has(n.text)) {
          const reads = colls.has(n.text) ? GUARD_COLL_READS : GUARD_REGEX_READS;
          const propRead = ts.isPropertyAccessExpression(parent) && parent.expression === n && reads.has(parent.name.text);
          const matchArg = regexes.has(n.text) && ts.isCallExpression(parent) && parent.arguments.length === 1 && parent.arguments[0] === n && ts.isPropertyAccessExpression(unwrap(parent.expression)) && unwrap(parent.expression).name.text === "match";
          const safeCollRead = colls.has(n.text) && (isArrayFromArg(n, parent) || isArraySpread(n, parent));
          if (!propRead && !matchArg && !safeCollRead) {
            colls.delete(n.text);
            regexes.delete(n.text);
          }
        }
        if (constObjLits.has(n.text) && !isPureObjRead(n, parent)) {
          constObjLits.delete(n.text);
        }
      }
    }
    n.forEachChild(visitUses);
  };
  sf.forEachChild(visitUses);
  for (const [collName, info] of derivedColls) {
    const objPos = constObjLitPos.get(info.obj);
    if (!constObjLits.has(info.obj) || objPos === undefined || objPos >= info.pos) {
      colls.delete(collName);
    }
  }

  function constName(name, scope) {
    return consts.has(name) && !scope.has(name);
  }

  function literalString(e) {
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text;
    return null;
  }

  function isLitScalar(x) {
    return ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x) || ts.isNumericLiteral(x);
  }

  function isLitArray(e) {
    return ts.isArrayLiteralExpression(e) && e.elements.every(isLitScalar);
  }

  function literalObj(e) {
    e = unwrap(e);
    if (!ts.isObjectLiteralExpression(e)) return false;
    return e.properties.every((p) => {
      if (!ts.isPropertyAssignment(p)) return false;
      const v = unwrap(p.initializer);
      return isLitScalar(v) || isLitArray(v);
    });
  }

  function unwrapSetAndFlat(e) {
    e = unwrap(e);
    if (ts.isNewExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === "Set") {
      if (!e.arguments || e.arguments.length !== 1) return null;
      e = unwrap(e.arguments[0]);
    }
    if (
      ts.isCallExpression(e) &&
      ts.isPropertyAccessExpression(unwrap(e.expression)) &&
      unwrap(e.expression).name.text === "flat" &&
      (e.arguments.length === 0 || (e.arguments.length === 1 && ts.isNumericLiteral(unwrap(e.arguments[0])) && unwrap(e.arguments[0]).text === "1"))
    ) {
      e = unwrap(unwrap(e.expression).expression);
    }
    return e;
  }

  function literalCollectionObjRef(e) {
    const inner = unwrapSetAndFlat(e);
    if (!inner || !ts.isCallExpression(inner) || inner.arguments.length !== 1) return null;
    const fn = calleeText(inner);
    if (fn !== "Object.values" && fn !== "Object.keys") return null;
    const arg = unwrap(inner.arguments[0]);
    if (ts.isIdentifier(arg) && constObjLits.has(arg.text)) return arg.text;
    return null;
  }

  function literalCollection(e) {
    const inner = unwrapSetAndFlat(e);
    if (!inner) return false;
    if (isLitArray(inner)) return true;
    if (ts.isCallExpression(inner) && inner.arguments.length === 1) {
      const fn = calleeText(inner);
      if (fn === "Object.values" || fn === "Object.keys") {
        return literalObj(inner.arguments[0]);
      }
    }
    return false;
  }

  function splitRegex(text) {
    const cut = text.lastIndexOf("/");
    return [text.slice(1, cut), text.slice(cut + 1)];
  }

  // The tested value: x, path.resolve(x) and the like, or the host of a URL.
  function subject(e) {
    e = unwrap(e);
    if (ts.isIdentifier(e)) return { name: e.text };
    if (ts.isCallExpression(e) && e.arguments.length === 1 && ts.isIdentifier(unwrap(e.arguments[0]))) {
      if (GUARD_COLLAPSE_ONE.has(calleeText(e))) return { name: unwrap(e.arguments[0]).text, collapsed: true };
      return null;
    }
    if (ts.isPropertyAccessExpression(e) && ["host", "hostname"].includes(e.name.text)) {
      const of = unwrap(e.expression);
      if (ts.isIdentifier(of)) return { name: of.text, host: "prop" };
      if (urlOf(of) !== null && urlOf(of) !== "") return { name: urlOf(of), host: "direct" };
    }
    // One property of a name (`body.id`): guards a sink that reads only it (_ir_sink_var).
    if (ts.isPropertyAccessExpression(e) && ts.isIdentifier(unwrap(e.expression))) {
      return { name: `${unwrap(e.expression).text}.${e.name.text}` };
    }
    return null;
  }

  // For new URL(...): the name it parses ("" when it is not one name alone), else null.
  function urlOf(e) {
    if (!ts.isNewExpression(e) || !ts.isIdentifier(e.expression) || e.expression.text !== "URL") return null;
    const args = e.arguments ?? [];
    return args.length === 1 && ts.isIdentifier(unwrap(args[0])) ? unwrap(args[0]).text : "";
  }

  // How many consts deep a value is read through; a cycle stops here too.
  const CONST_DEPTH = 8;
  const MODULE_SCOPE = new Set();

  function stringValue(e, scope, depth = 0) {
    e = unwrap(e);
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text;
    if (isSep(e)) return "/"; // as a value only to tell a bare separator from a base
    if (ts.isIdentifier(e)) {
      if (!constName(e.text, scope)) return null;
      if (consts.get(e.text) !== null || depth >= CONST_DEPTH) return consts.get(e.text);
      return stringValue(constInits.get(e.text), MODULE_SCOPE, depth + 1);
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = stringValue(e.left, scope, depth);
      const right = stringValue(e.right, scope, depth);
      return left !== null && right !== null ? left + right : null;
    }
    if (ts.isTemplateExpression(e)) {
      let s = e.head.text;
      for (const span of e.templateSpans) {
        const v = stringValue(span.expression, scope, depth);
        if (v === null) return null;
        s += v + span.literal.text;
      }
      return s;
    }
    return null;
  }

  function isSep(e) {
    return ts.isPropertyAccessExpression(e) && calleeTextOf(e) === "path.sep";
  }
  function isSepExpr(e, scope) {
    if (isSep(e)) return true;
    const v = stringValue(e, scope);
    return v !== null && v.length > 0 && /^[/\\]+$/.test(v);
  }
  function isBareRoot(e, scope) {
    e = unwrap(e);
    if (isSep(e)) return true;
    if (
      ts.isCallExpression(e) &&
      GUARD_COLLAPSE.has(calleeText(e)) &&
      e.arguments.length > 0 &&
      e.arguments.every((a) => isBareRoot(a, scope))
    ) {
      return true;
    }
    const v = stringValue(e, scope);
    return v !== null && /^[/\\]+$/.test(v);
  }
  function pathFlavor(name) {
    if (name.startsWith("path.posix.")) return "posix";
    if (name.startsWith("path.win32.")) return "win32";
    return "default";
  }
  function calleeTextOf(e) {
    return e.getText().replace(/\s+/g, "");
  }
  function identReads(e) {
    const out = new Set();
    const walk = (n) => {
      if (ts.isIdentifier(n)) {
        const p = n.parent;
        if (p && ts.isPropertyAccessExpression(p) && p.name === n) return;
        if (p && (ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p)) && p.name === n) return;
        out.add(n.text);
        return;
      }
      n.forEachChild(walk);
    };
    walk(e);
    return [...out];
  }
  function exprKey(e) {
    e = unwrap(e);
    if (ts.isIdentifier(e)) return `id:${e.text}`;
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) {
      return `str:${JSON.stringify(e.text)}`;
    }
    if (ts.isPropertyAccessExpression(e)) {
      const recv = exprKey(e.expression);
      return recv !== null ? `${recv}.${e.name.text}` : null;
    }
    if (ts.isCallExpression(e)) {
      const callee = exprKey(e.expression);
      if (callee === null) return null;
      const args = e.arguments.map(exprKey);
      return args.every((a) => a !== null) ? `${callee}(${args.join(",")})` : null;
    }
    return null;
  }
  function sameBaseExpr(a, b) {
    a = unwrap(a);
    b = unwrap(b);
    if (ts.isIdentifier(a) && ts.isIdentifier(b)) return a.text === b.text;
    if (
      ts.isCallExpression(a) &&
      ts.isCallExpression(b) &&
      GUARD_ABSOLUTE.has(calleeText(a)) &&
      GUARD_ABSOLUTE.has(calleeText(b))
    ) {
      const ka = exprKey(a);
      return ka !== null && ka === exprKey(b);
    }
    return false;
  }
  function sepToken(e, scope) {
    e = unwrap(e);
    if (isSep(e)) return "path.sep";
    const v = stringValue(e, scope);
    return v !== null && v.length > 0 && /^[/\\]+$/.test(v) ? v : null;
  }
  function trailingSepToken(e, scope) {
    e = unwrap(e);
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return sepToken(e.right, scope);
    }
    if (ts.isTemplateExpression(e) && e.head.text === "" && e.templateSpans.length >= 1) {
      const last = e.templateSpans[e.templateSpans.length - 1];
      if (e.templateSpans.length === 1 && /^[/\\]+$/.test(last.literal.text)) {
        return last.literal.text;
      }
      if (
        e.templateSpans.length === 2 &&
        e.templateSpans[0].literal.text === "" &&
        last.literal.text === ""
      ) {
        return sepToken(last.expression, scope);
      }
    }
    return null;
  }
  function endsWithSepTernary(e, scope) {
    if (!ts.isConditionalExpression(e)) return null;
    let condExpr = unwrap(e.condition);
    let negated = false;
    while (ts.isPrefixUnaryExpression(condExpr) && condExpr.operator === ts.SyntaxKind.ExclamationToken) {
      negated = !negated;
      condExpr = unwrap(condExpr.operand);
    }
    if (!ts.isCallExpression(condExpr) || condExpr.arguments.length !== 1) return null;
    const callee = unwrap(condExpr.expression);
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== "endsWith") return null;
    const sep = sepToken(condExpr.arguments[0], scope);
    if (sep === null) return null;
    const baseExpr = unwrap(callee.expression);
    const whenEnds = negated ? e.whenFalse : e.whenTrue;
    const whenNot = negated ? e.whenTrue : e.whenFalse;
    if (!sameBaseExpr(whenEnds, baseExpr) || isBareRoot(baseExpr, scope)) return null;
    const addedSep = trailingSepToken(whenNot, scope);
    if (addedSep === null || addedSep !== sep) return null;
    return { baseExpr, whenNot };
  }
  function baseSepInfo(e, scope) {
    e = unwrap(e);
    if (ts.isConditionalExpression(e)) {
      const tern = endsWithSepTernary(e, scope);
      if (!tern) return null;
      const info = baseSepInfo(tern.whenNot, scope);
      if (!info) return null;
      const match = info.base
        ? ts.isIdentifier(tern.baseExpr) && info.base === tern.baseExpr.text
        : info.abs && ts.isCallExpression(tern.baseExpr) && info.expr === exprKey(tern.baseExpr);
      return match ? info : null;
    }
    let base = null;
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken && isSepExpr(e.right, scope)) {
      base = unwrap(e.left);
    } else if (ts.isTemplateExpression(e) && e.head.text === "" && e.templateSpans.length >= 1) {
      const last = e.templateSpans[e.templateSpans.length - 1];
      if (e.templateSpans.length === 1 && /^[/\\]+$/.test(last.literal.text)) {
        base = unwrap(last.expression);
      } else if (e.templateSpans.length === 2 && e.templateSpans[0].literal.text === "" && last.literal.text === "" && isSepExpr(last.expression, scope)) {
        base = unwrap(e.templateSpans[0].expression);
      }
    }
    if (!base) return null;
    if (ts.isIdentifier(base)) return { base: base.text, abs: false, reads: [base.text] };
    if (ts.isCallExpression(base) && GUARD_ABSOLUTE.has(calleeText(base))) {
      const key = exprKey(base);
      return key !== null ? { base: null, abs: true, reads: identReads(base), expr: key } : null;
    }
    return null;
  }
  function httpObjInfo(obj) {
    const routing = new Set();
    for (const p of obj.properties) {
      if (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) {
        return { dynamic: true, routing: [] };
      }
      if (p.name && ts.isComputedPropertyName(p.name)) return { dynamic: true, routing: [] };
      const key = propertyName(p.name);
      if (key === null || key === "__proto__") return { dynamic: true, routing: [] };
      if (HTTP_ROUTING_KEYS.has(key)) {
        const val = ts.isPropertyAssignment(p) ? p.initializer : p.name;
        identReads(val).forEach((x) => routing.add(x));
      }
    }
    return { dynamic: false, routing: [...routing] };
  }

  function isConst(e, scope) {
    e = unwrap(e);
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return true;
    if (ts.isIdentifier(e)) return constName(e.text, scope);
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return isConst(e.left, scope) && isConst(e.right, scope);
    }
    if (ts.isTemplateExpression(e)) return e.templateSpans.every((s) => isConst(s.expression, scope));
    return isSep(e);
  }

  function endsWithSep(e, scope, depth = 0) {
    e = unwrap(e);
    if (ts.isConditionalExpression(e)) {
      if (
        !isBareRoot(e.whenTrue, scope) &&
        !isBareRoot(e.whenFalse, scope) &&
        endsWithSep(e.whenTrue, scope, depth) &&
        endsWithSep(e.whenFalse, scope, depth)
      ) {
        return true;
      }
      const tern = endsWithSepTernary(e, scope);
      return tern !== null && isConst(tern.baseExpr, scope) && endsWithSep(tern.whenNot, scope, depth);
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return isConst(e.left, scope) && endsWithSep(e.right, scope, depth);
    }
    if (isSep(e)) return true;
    if (ts.isTemplateExpression(e)) {
      if (!isConst(e, scope)) return false;
      const last = e.templateSpans[e.templateSpans.length - 1];
      if (/[/\\]$/.test(last.literal.text)) return true;
      return last.literal.text === "" && endsWithSep(last.expression, scope, depth);
    }
    if (ts.isIdentifier(e) && constName(e.text, scope) && consts.get(e.text) === null) {
      return depth < CONST_DEPTH && endsWithSep(constInits.get(e.text), MODULE_SCOPE, depth + 1);
    }
    return /[/\\]$/.test(stringValue(e, scope) ?? "");
  }

  // A test in positive form: the closed shape that holds when the value passed.
  function cond(e, scope) {
    e = unwrap(e);
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
      return { not: cond(e.operand, scope) };
    }
    if (ts.isIdentifier(e)) return { var: e.text, nil: false };
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.AmpersandAmpersandToken) return { and: [cond(e.left, scope), cond(e.right, scope)] };
      if (op === ts.SyntaxKind.BarBarToken) return { or: [cond(e.left, scope), cond(e.right, scope)] };
      const equal = [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken].includes(op);
      const unequal = [ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(op);
      if (!equal && !unequal) return null;
      for (const [a, b] of [[e.left, e.right], [e.right, e.left]]) {
        const of = unwrap(a);
        const kind = unwrap(b);
        if (ts.isTypeOfExpression(of) && ts.isStringLiteral(kind) && GUARD_NUMBER_TYPES.has(kind.text)) {
          const inner = unwrap(of.expression);
          if (!ts.isIdentifier(inner)) return null;
          const leaf = { type: true, s: { name: inner.text } };
          return equal ? leaf : { not: leaf };
        }
        if (ts.isTypeOfExpression(of) && ts.isStringLiteral(kind) && kind.text === "string") {
          const s = subject(of.expression);
          if (s === null || s.collapsed || s.host) return null;
          const leaf = { string_type: true, s };
          return equal ? leaf : { not: leaf };
        }
        // u.protocol or new URL(x).protocol: only named as a near miss, never a guard.
        if (ts.isPropertyAccessExpression(of) && of.name.text === "protocol") {
          const url = unwrap(of.expression);
          let s = null;
          if (ts.isIdentifier(url)) s = { name: url.text, host: "prop" };
          else if (urlOf(url)) s = { name: urlOf(url), host: "direct" };
          if (s === null) return null;
          const leaf = { scheme: s };
          return equal ? leaf : { not: leaf };
        }
        // Equal to a constant: a one-element allow-list.
        const s = ts.isIdentifier(of) || ts.isPropertyAccessExpression(of) ? subject(of) : null;
        if (s !== null && isConst(kind, scope)) {
          const leaf = { member: true, s };
          const lit = literalString(kind);
          if (lit !== null) leaf.eq = lit;
          return equal ? leaf : { not: leaf };
        }
      }
      // Equal to a local/absolute base: only paired with a prefix check in CWE-22.
      const left = unwrap(e.left);
      const right = unwrap(e.right);
      if (ts.isIdentifier(left) && ts.isIdentifier(right)) {
        const leaf = { eq_vars: [left.text, right.text] };
        return equal ? leaf : { not: leaf };
      }
      for (const [a, b] of [[left, right], [right, left]]) {
        const of = unwrap(a);
        const kind = unwrap(b);
        const s = ts.isIdentifier(of) || ts.isPropertyAccessExpression(of) ? subject(of) : null;
        if (s !== null && ts.isCallExpression(kind) && GUARD_ABSOLUTE.has(calleeText(kind))) {
          const key = exprKey(kind);
          if (key === null) return null;
          const leaf = {
            eq_base: { abs: true, reads: identReads(kind), expr: key },
            s,
          };
          return equal ? leaf : { not: leaf };
        }
      }
      return null;
    }
    if (!ts.isCallExpression(e)) return null;
    return knownCall(e, scope) ?? callLeaf(e, scope);
  }

  // Any other call, as its callee's name token and its arguments' subjects; a
  // call edge says what it runs.
  function callLeaf(e, scope) {
    const callee = unwrap(e.expression);
    let token = null;
    if (ts.isIdentifier(callee)) token = callee;
    else if (ts.isPropertyAccessExpression(callee)) token = callee.name;
    if (token === null || e.arguments.some((a) => ts.isSpreadElement(a))) return null;
    const [line, col] = tokenAt(token);
    return {
      call: {
        line, col,
        args: e.arguments.map((a) => subject(a)),
        arg_reads: e.arguments.map((a) => identReads(a)),
        arg_roots: e.arguments.map((a) => isBareRoot(a, scope)),
      },
    };
  }

  function knownCall(e, scope) {
    if (e.arguments.length !== 1) return null;
    const arg = e.arguments[0];
    const callee = unwrap(e.expression);
    if (!ts.isPropertyAccessExpression(callee)) return null;
    const method = callee.name.text;
    const receiver = unwrap(callee.expression);
    if (method === "includes" || method === "has") {
      const known = ts.isIdentifier(receiver)
        ? colls.has(receiver.text) && !scope.has(receiver.text)
        : literalCollection(receiver);
      return known ? { member: true, s: subject(arg) } : null;
    }
    if (GUARD_IS_ABS.has(calleeTextOf(callee)) && ts.isIdentifier(unwrap(arg))) {
      return { is_abs: unwrap(arg).text, flavor: pathFlavor(calleeTextOf(callee)) };
    }
    if (method === "startsWith") {
      const uarg = unwrap(arg);
      let usesSep = isSep(uarg);
      if (ts.isBinaryExpression(uarg) && uarg.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        usesSep = isSep(unwrap(uarg.right));
      } else if (ts.isTemplateExpression(uarg) && uarg.templateSpans.length >= 1) {
        const last = uarg.templateSpans[uarg.templateSpans.length - 1];
        usesSep = last.literal.text === "" && isSep(unwrap(last.expression));
      }
      const pref = { value: stringValue(arg, scope), sep: endsWithSep(arg, scope), uses_sep: usesSep };
      if (ts.isIdentifier(uarg) && !constName(uarg.text, scope)) {
        pref.base_ref = { var: uarg.text };
      } else {
        const info = baseSepInfo(uarg, scope);
        if (info) pref.base_ref = info;
      }
      return { prefix: pref, s: subject(receiver) };
    }
    if (method === "test") {
      let regex = null;
      if (ts.isRegularExpressionLiteral(receiver)) regex = splitRegex(receiver.text);
      else if (ts.isIdentifier(receiver) && !scope.has(receiver.text)) regex = regexes.get(receiver.text) ?? null;
      return regex === null ? null : { regex: regex[0], flags: regex[1], s: subject(arg) };
    }
    if (method === "match") {
      let regex = null;
      const uarg = unwrap(arg);
      if (ts.isRegularExpressionLiteral(uarg)) regex = splitRegex(uarg.text);
      else if (ts.isIdentifier(uarg) && !scope.has(uarg.text)) regex = regexes.get(uarg.text) ?? null;
      return regex === null ? null : { regex: regex[0], flags: regex[1], s: subject(receiver) };
    }
    if (["Number.isInteger", "Number.isSafeInteger"].includes(calleeTextOf(callee))) {
      const inner = unwrap(arg);
      return ts.isIdentifier(inner) ? { type: true, s: { name: inner.text } } : null;
    }
    return null;
  }

  function isFsPromisesRealpath(e, scope) {
    const c = unwrap(e.expression);
    if (!ts.isPropertyAccessExpression(c) || c.name.text !== "realpath") return false;
    const recv = unwrap(c.expression);
    return (
      ts.isIdentifier(recv) &&
      fsPromisesModules.has(recv.text) &&
      !(scope && scope.has(recv.text)) &&
      !written.has(recv.text)
    );
  }
  const isCollapse = (e, scope) => GUARD_COLLAPSE.has(calleeText(e)) || isFsPromisesRealpath(e, scope);
  const isAbsolute = (e, scope) => GUARD_ABSOLUTE.has(calleeText(e)) || isFsPromisesRealpath(e, scope);

  function value(e, scope, depth = 0) {
    e = unwrap(e);
    if (ts.isAwaitExpression(e)) e = unwrap(e.expression);
    if (isBareRoot(e, scope)) return { bare_root: true };
    if (
      ts.isStringLiteral(e) ||
      ts.isNoSubstitutionTemplateLiteral(e) ||
      ts.isNumericLiteral(e) ||
      e.kind === ts.SyntaxKind.TrueKeyword ||
      e.kind === ts.SyntaxKind.FalseKeyword
    ) {
      return { const: true };
    }
    if (ts.isIdentifier(e)) {
      return constName(e.text, scope) ? { copy: e.text, const: true } : { copy: e.text };
    }
    if (ts.isCallExpression(e) && isCollapse(e, scope)) {
      // path.join(base, "/etc/passwd") stays under base, so only a collapse of the
      // value alone is the same file as the value.
      const one = e.arguments.length === 1 && ts.isIdentifier(unwrap(e.arguments[0]));
      const out = { collapse: true, of: one ? unwrap(e.arguments[0]).text : null };
      if (isAbsolute(e, scope)) {
        out.abs = true;
        out.reads = identReads(e);
      }
      return out;
    }
    if (ts.isCallExpression(e) && GUARD_RELATIVE.has(calleeText(e)) && e.arguments.length === 2) {
      const target = subject(e.arguments[1]);
      if (target !== null && !target.host) {
        return {
          rel: {
            target: target.name,
            base_reads: identReads(e.arguments[0]),
            base_root: isBareRoot(e.arguments[0], scope),
            flavor: pathFlavor(calleeText(e)),
          },
        };
      }
    }
    const baseSep = baseSepInfo(e, scope);
    if (baseSep !== null) return { base_sep: baseSep };
    if (ts.isConditionalExpression(e)) {
      if (depth >= 8) return null;
      const t = value(e.whenTrue, scope, depth + 1);
      const f = value(e.whenFalse, scope, depth + 1);
      if (t?.collapse && f?.collapse) {
        const out = {
          collapse: true,
          of: t.of !== null && t.of === f.of ? t.of : null,
        };
        if (t.abs && f.abs) {
          out.abs = true;
          out.reads = identReads(e);
        }
        return out;
      }
      return null;
    }
    if (ts.isObjectLiteralExpression(e)) return { obj: httpObjInfo(e) };
    const url = urlOf(e);
    if (url !== null) return { url };
    const test = cond(e, scope);
    return test ? { slot: 0, nil: false, test } : null;
  }

  function arrayElems(expr) {
    const e = unwrap(expr);
    if (!ts.isArrayLiteralExpression(e)) return null;
    return e.elements.map((el) => {
      const u = unwrap(el);
      if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) return { lit: u.text };
      if (ts.isIdentifier(u)) return { var: u.text };
      return { other: true };
    });
  }

  function assigns(node, scope) {
    const out = [];
    if (ts.isVariableStatement(node)) {
      for (const d of node.declarationList.declarations) {
        const targets = bindingNames(d.name);
        if (!targets.length) continue;
        const isIdent = ts.isIdentifier(d.name);
        const v = d.initializer !== undefined && isIdent ? value(d.initializer, scope) : null;
        const reads = d.initializer !== undefined ? identReads(d.initializer) : [];
        const elems = d.initializer !== undefined && isIdent ? arrayElems(d.initializer) : null;
        const entry = { line: lineOf(d), targets, value: v, reads, decl: true };
        if (elems !== null) entry.array_elems = elems;
        out.push(entry);
      }
    } else if (ts.isExpressionStatement(node) && isAssignment(node.expression)) {
      const e = node.expression;
      const targets = targetNames(e.left);
      const plain = e.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(unwrap(e.left));
      if (targets.length) {
        const elems = plain ? arrayElems(e.right) : null;
        const entry = {
          line: lineOf(node), targets,
          value: plain ? value(e.right, scope) : null,
          reads: identReads(e.right),
        };
        if (elems !== null) entry.array_elems = elems;
        out.push(entry);
      }
    }
    return out;
  }

  function exits(s) {
    if (ts.isReturnStatement(s) || ts.isThrowStatement(s) || ts.isContinueStatement(s) || ts.isBreakStatement(s)) {
      return true;
    }
    return ts.isExpressionStatement(s) && ts.isCallExpression(s.expression) && calleeText(s.expression) === "process.exit";
  }

  const asList = (s) => (ts.isBlock(s) ? [...s.statements] : [s]);

  // A return: "false" for a value that is never true (false, null, undefined, 0,
  // "", or none), and the check the value is, if it is one.
  function returned(e, scope) {
    if (e === undefined) return { kind: "return", ret: "false", test: null };
    const v = unwrap(e);
    const never =
      v.kind === ts.SyntaxKind.FalseKeyword ||
      v.kind === ts.SyntaxKind.NullKeyword ||
      ts.isVoidExpression(v) ||
      (ts.isIdentifier(v) && v.text === "undefined" && !scope.has("undefined")) ||
      (ts.isNumericLiteral(v) && Number(v.text) === 0) ||
      ((ts.isStringLiteral(v) || ts.isNoSubstitutionTemplateLiteral(v)) && v.text === "");
    const out = {
      kind: "return", ret: never ? "false" : "other", test: cond(e, scope),
      ret_text: v.getText(sf).trim(),
    };
    if (ts.isIdentifier(v)) out.ret_var = v.text;
    else if (
      ts.isCallExpression(v) &&
      isAbsolute(v, scope) &&
      v.arguments.length === 1 &&
      ts.isIdentifier(unwrap(v.arguments[0]))
    ) {
      out.ret_abs = true;
      out.ret_var = unwrap(v.arguments[0]).text;
    } else if (ts.isObjectLiteralExpression(v)) {
      const vars = [];
      let simple = true;
      for (const p of v.properties) {
        if (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) {
          simple = false;
          break;
        }
        if (p.name && ts.isComputedPropertyName(p.name)) {
          simple = false;
          break;
        }
        const pv = unwrap(ts.isPropertyAssignment(p) ? p.initializer : p.name);
        if (ts.isIdentifier(pv)) {
          vars.push(pv.text);
        } else if (
          !(
            ts.isStringLiteral(pv) || ts.isNoSubstitutionTemplateLiteral(pv) ||
            ts.isNumericLiteral(pv) ||
            [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(pv.kind)
          )
        ) {
          simple = false;
          break;
        }
      }
      if (simple) out.ret_obj_vars = vars;
    }
    return out;
  }

  function stmt(node, scope) {
    const out = { line: lineOf(node), end: endOf(node) };
    const block = (list) => list.map((s) => stmt(s, scope));
    if (ts.isIfStatement(node)) {
      const then = asList(node.thenStatement);
      const blocks = [block(then)];
      if (node.elseStatement !== undefined) blocks.push(block(asList(node.elseStatement)));
      return {
        ...out, kind: "if", test: cond(node.expression, scope),
        exits: then.length > 0 && exits(then[then.length - 1]), blocks,
      };
    }
    if (ts.isIterationStatement(node, false)) return { ...out, blocks: [block(asList(node.statement))] };
    if (ts.isBlock(node)) return { ...out, blocks: [block([...node.statements])] };
    if (ts.isTryStatement(node)) {
      const parts = [node.tryBlock, node.catchClause?.block, node.finallyBlock].filter((b) => b !== undefined);
      return { ...out, blocks: parts.map((b) => block([...b.statements])) };
    }
    if (ts.isSwitchStatement(node)) return { ...out, blocks: node.caseBlock.clauses.map((c) => block([...c.statements])) };
    if (ts.isLabeledStatement(node)) return { ...out, blocks: [block([node.statement])] };
    if (ts.isReturnStatement(node)) return { ...out, ...returned(node.expression, scope) };
    if (ts.isExpressionStatement(node)) {
      let expr = unwrap(node.expression);
      while (ts.isAwaitExpression(expr)) expr = unwrap(expr.expression);
      if (ts.isCallExpression(expr)) {
        const callee = unwrap(expr.expression);
        const shortName = ts.isIdentifier(callee)
          ? callee.text
          : ts.isPropertyAccessExpression(callee)
            ? callee.name.text
            : "";
        if (GUARD_VALIDATOR_CALL_RE.test(shortName)) {
          const argIdents = [...new Set(expr.arguments.flatMap((a) => identReads(a)))];
          return { ...out, kind: "call_stmt", name: shortName, args: argIdents };
        }
      }
    }
    const found = assigns(node, scope);
    return found.length ? { ...out, assigns: found } : out;
  }

  function func(fn, scope) {
    const stores = [];
    const loops = [];
    const httpCalls = [];
    const httpArg0Nodes = new Set();
    const objEscapes = new Set();
    let opaque = false; // a direct eval or `with` can write any local
    let returns = 0;
    const params = fn.parameters.flatMap((p) => bindingNames(p.name));
    const walk = (n, nested) => {
      const line = lineOf(n);
      if (ts.isReturnStatement(n) && !nested) returns++;
      if (isFunctionLike(n)) {
        for (const p of n.parameters) bindingNames(p.name).forEach((x) => stores.push([x, line, true]));
        if (n.name !== undefined && ts.isIdentifier(n.name)) stores.push([n.name.text, line, nested]);
        n.forEachChild((c) => walk(c, true));
        return;
      }
      if (ts.isVariableDeclaration(n)) bindingNames(n.name).forEach((x) => stores.push([x, line, nested]));
      else if (ts.isClassDeclaration(n) || ts.isClassExpression(n)) {
        // Field initializers and static blocks run at `new` or later, not here.
        if (n.name !== undefined) stores.push([n.name.text, line, nested]);
        n.forEachChild((c) => walk(c, true));
        return;
      }
      else if (isAssignment(n)) targetNames(n.left).forEach((x) => stores.push([x, line, nested]));
      else if (
        (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
        [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(n.operator)
      ) {
        targetNames(n.operand).forEach((x) => stores.push([x, line, nested]));
      } else if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) {
        targetNames(n.initializer).forEach((x) => stores.push([x, line, nested]));
      } else if (ts.isWithStatement(n)) opaque = true;
      else if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "eval") opaque = true;
      else if (ts.isIdentifier(n) && n.text === "arguments") {
        // In sloppy mode, arguments[0] = v rewrites the first parameter, from an
        // arrow function inside too.
        params.forEach((x) => stores.push([x, line, true]));
      }
      if (ts.isCallExpression(n) && n.arguments.length >= 1) {
        const callee = unwrap(n.expression);
        const isHttpCall =
          ts.isPropertyAccessExpression(callee) &&
          ts.isIdentifier(unwrap(callee.expression)) &&
          httpModules.has(unwrap(callee.expression).text) &&
          !scope.has(unwrap(callee.expression).text) &&
          !written.has(unwrap(callee.expression).text) &&
          ["request", "get"].includes(callee.name.text);
        if (isHttpCall) {
          const a0 = unwrap(n.arguments[0]);
          httpArg0Nodes.add(a0);
          if (ts.isIdentifier(a0)) httpCalls.push([line, { var: a0.text }]);
          else if (ts.isObjectLiteralExpression(a0)) {
            httpCalls.push([line, { obj: httpObjInfo(a0), text: a0.getText(sf).trim() }]);
          }
        }
      }
      if (ts.isIdentifier(n) && !httpArg0Nodes.has(n)) {
        const p = n.parent;
        const isDecl = p && ts.isVariableDeclaration(p) && p.name === n;
        const isParam = p && ts.isParameter(p) && p.name === n;
        const isPropName =
          p &&
          (ts.isPropertyAccessExpression(p) ||
            ts.isPropertyAssignment(p) ||
            ts.isMethodDeclaration(p)) &&
          p.name === n;
        if (!isDecl && !isParam && !isPropName) objEscapes.add(n.text);
      }
      if (ts.isIterationStatement(n, false)) loops.push([line, endOf(n)]);
      n.forEachChild((c) => walk(c, nested));
    };
    fn.body.forEachChild((c) => walk(c, false));
    let body = ts.isBlock(fn.body) && !opaque ? fn.body.statements.map((s) => stmt(s, scope)) : [];
    if (!ts.isBlock(fn.body) && !opaque) {
      // An arrow function's expression body is its one return.
      returns = 1;
      body = [{ line: lineOf(fn.body), end: endOf(fn.body), ...returned(fn.body, scope) }];
    }
    // Positional parameters (null for a pattern or a rest one). A call to an async
    // function, a generator or a decorated one returns something else than its body,
    // and a method, or a function whose name is assigned, may be replaced by another.
    const positional = fn.parameters
      .filter((p) => !(ts.isIdentifier(p.name) && p.name.text === "this"))
      .map((p) => (ts.isIdentifier(p.name) && !p.dotDotDotToken ? p.name.text : null));
    const wrapped =
      (fn.modifiers ?? []).some((m) => m.kind === ts.SyntaxKind.AsyncKeyword || ts.isDecorator(m)) ||
      fn.asteriskToken !== undefined ||
      !fixedName(fn);
    // Collect reference lines for local variables declared with array literals so CWE-88
    // can prove the array is used only at the sink line (no aliasing, escape, or mutation).
    const arrVars = new Set();
    const collectArrVars = (list) => {
      for (const s of list) {
        for (const a of s.assigns || []) {
          if (a.decl && a.array_elems) a.targets.forEach((t) => arrVars.add(t));
        }
        for (const b of s.blocks || []) collectArrVars(b);
      }
    };
    collectArrVars(body);
    const arrRefs = {};
    if (arrVars.size > 0) {
      const walkRefs = (n) => {
        if (ts.isIdentifier(n) && arrVars.has(n.text)) {
          const p = n.parent;
          const isDecl = p && ts.isVariableDeclaration(p) && p.name === n;
          const isParam = p && ts.isParameter(p) && p.name === n;
          const isPropName =
            p &&
            (ts.isPropertyAccessExpression(p) ||
              ts.isPropertyAssignment(p) ||
              ts.isMethodDeclaration(p)) &&
            p.name === n;
          if (!isDecl && !isParam && !isPropName) {
            (arrRefs[n.text] ||= []).push(lineOf(n));
          }
        }
        n.forEachChild(walkRefs);
      };
      fn.body.forEachChild(walkRefs);
    }
    return {
      start: lineOf(fn), end: endOf(fn), locals: [...new Set([...params, ...stores.map((s) => s[0])])],
      stores, loops, body, params: positional, returns, wrapped,
      http_calls: httpCalls, obj_escapes: [...objEscapes], arr_refs: arrRefs,
    };
  }

  // Every name an assignment writes, or a declaration with a value anywhere in the
  // file writes (`var f = ...` replaces a function f declared before it).
  const assigned = new Set();
  const written = new Set();
  const visitStores = (n) => {
    if (isAssignment(n)) {
      targetNames(n.left).forEach((x) => {
        assigned.add(x);
        written.add(x);
      });
    }
    if (ts.isVariableDeclaration(n) && n.initializer !== undefined) {
      bindingNames(n.name).forEach((x) => assigned.add(x));
    }
    n.forEachChild(visitStores);
  };
  sf.forEachChild(visitStores);

  // A function declaration whose name nothing assigns, or a function that is a
  // const's value: what a call by that name runs.
  function fixedName(fn) {
    if (ts.isFunctionDeclaration(fn)) return fn.name !== undefined && !assigned.has(fn.name.text);
    if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false;
    const decl = fn.parent;
    return (
      ts.isVariableDeclaration(decl) && decl.initializer === fn && ts.isIdentifier(decl.name) &&
      ts.isVariableDeclarationList(decl.parent) && (decl.parent.flags & ts.NodeFlags.Const) !== 0
    );
  }

  const funcs = [];
  const visit = (n) => {
    if (isFunctionLike(n) && n.body !== undefined) funcs.push(func(n, scopeOf(outermost(n))));
    n.forEachChild(visit);
  };
  sf.forEachChild(visit);
  return { lang: "typescript", funcs };
}

const AUTHZ_METHODS = new Set(["get", "post", "put", "patch", "delete", "all", "options", "head"]);
const AUTHZ_WORD = /auth|jwt|login|api_?key|credential|password|secret|signature|permission|role|admin|verify|guard|protect|principal|identity|current_?user|bearer|check_?access|has_?access|can_?access|token(?!count)/i;
const AUTHZ_PRIV_CALL = /admin|superuser|role|permission|privilege|rbac|casbin|authoriz|enforce|policy|staff|owner|accessible|checkaccess|hasaccess|canaccess/i;
const AUTHZ_PRIV_FIELD = /admin|superuser|role|permission|privilege|staff/i;
const AUTHZ_SECRET_NAME = /key|secret|token|password/i;
const AUTHZ_INPUT_PROPS = new Set(["params", "query", "body", "headers", "cookies", "req"]);
const AUTHZ_LOOPBACK = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

function authzFacts(files) {
  return parseFacts(files, authzFile);
}

function authzFile(sf) {
  const srcLines = sf.text.split("\n");
  const lineOf = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const lineText = (line) => (srcLines[line - 1] ?? "").trim();
  const commentNear = (line) => {
    const cur = srcLines[line - 1] ?? "";
    const prev = srcLines[line - 2] ?? "";
    const idx = cur.indexOf("//");
    const c1 = idx >= 0 ? cur.slice(idx) : "";
    const c2 = prev.trim().startsWith("//") || prev.trim().startsWith("/*") ? prev : "";
    return `${c2} ${c1}`.trim();
  };
  const strLit = (e) => {
    if (!e) return null;
    e = unwrap(e);
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text;
    return null;
  };
  const unwrapAwait = (e) => {
    e = unwrap(e);
    while (ts.isAwaitExpression(e)) e = unwrap(e.expression);
    return e;
  };
  const isEnvRead = (e) => {
    if (!e) return false;
    e = unwrap(e);
    if (ts.isPropertyAccessExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
      return e.expression.expression.getText(sf) === "process" && e.expression.name.text === "env";
    }
    if (ts.isElementAccessExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
      return e.expression.expression.getText(sf) === "process" && e.expression.name.text === "env";
    }
    return false;
  };
  const isEmptyEnvInit = (e) => {
    if (!e) return false;
    e = unwrap(e);
    if (isEnvRead(e)) return true;
    if (
      ts.isBinaryExpression(e) &&
      (e.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
        e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    ) {
      return isEmptyEnvInit(e.left) && (strLit(e.right) === "" || isEmptyEnvInit(e.right));
    }
    return false;
  };
  const constStrings = new Map();
  const hostFromExpr = (e) => {
    if (!e) return null;
    e = unwrap(e);
    const s = strLit(e);
    if (s !== null) return s;
    if (ts.isIdentifier(e) && constStrings.has(e.text)) return constStrings.get(e.text);
    if (
      ts.isBinaryExpression(e) &&
      (e.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
        e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    ) {
      const fallback = hostFromExpr(e.right);
      if (fallback !== null) return fallback;
    }
    return null;
  };
  const AUTHZ_PRINCIPAL_RECV = new Set(["req", "request", "ctx", "c"]);
  const isAssignLhs = (node) => {
    const p = node.parent;
    return (
      p &&
      ts.isBinaryExpression(p) &&
      p.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      p.left === node
    );
  };
  const isOptionalUserRead = (node) => {
    if (node.questionDotToken) return true;
    const p = node.parent;
    return p && ts.isPropertyAccessExpression(p) && p.expression === node && Boolean(p.questionDotToken);
  };
  const nodeMentionsAuth = (node) => {
    let found = false;
    const walk = (n) => {
      if (found) return;
      if (ts.isIdentifier(n) && AUTHZ_WORD.test(n.text)) {
        found = true;
        return;
      }
      if (
        ts.isPropertyAccessExpression(n) &&
        n.name.text === "user" &&
        ts.isIdentifier(n.expression) &&
        AUTHZ_PRINCIPAL_RECV.has(n.expression.text) &&
        !isAssignLhs(n) &&
        !isOptionalUserRead(n)
      ) {
        found = true;
        return;
      }
      // Restrict .get("user") to Hono's `c`: Express req.get("user") reads a spoofable header.
      if (
        ts.isCallExpression(n) &&
        ts.isPropertyAccessExpression(n.expression) &&
        n.expression.name.text === "get" &&
        ts.isIdentifier(n.expression.expression) &&
        n.expression.expression.text === "c" &&
        n.arguments.length >= 1 &&
        strLit(n.arguments[0]) === "user"
      ) {
        const p = n.parent;
        const isCoalesced =
          p &&
          ts.isBinaryExpression(p) &&
          (p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
            p.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
          p.left === n;
        if (!isCoalesced) {
          found = true;
          return;
        }
      }
      n.forEachChild(walk);
    };
    if (node) walk(node);
    return found;
  };
  const isStatus401or403 = (expr) => {
    const txt = unwrap(expr).getText(sf).trim();
    return txt === "401" || txt === "403";
  };
  const isRefusalNode = (n) => {
    if (ts.isThrowStatement(n)) {
      const txt = n.getText(sf);
      if (/unauthori|forbidden|401|403|denied|auth/i.test(txt)) return true;
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const m = n.expression.name.text;
      if ((m === "status" || m === "code") && n.arguments.length >= 1 && isStatus401or403(n.arguments[0])) {
        return true;
      }
      if (
        (m === "text" || m === "json" || m === "send") &&
        n.arguments.length >= 2 &&
        isStatus401or403(n.arguments[n.arguments.length - 1])
      ) {
        return true;
      }
    }
    if (
      ts.isNewExpression(n) &&
      ts.isIdentifier(n.expression) &&
      n.expression.text === "Response" &&
      n.arguments &&
      n.arguments.length >= 2 &&
      ts.isObjectLiteralExpression(unwrap(n.arguments[1]))
    ) {
      for (const prop of unwrap(n.arguments[1]).properties) {
        if (
          ts.isPropertyAssignment(prop) &&
          propertyName(prop.name) === "status" &&
          isStatus401or403(prop.initializer)
        ) {
          return true;
        }
      }
    }
    return false;
  };
  const isDenyBranch = (stmt) => {
    if (!stmt) return false;
    let denies = false;
    const walk = (x) => {
      if (denies) return;
      if (ts.isReturnStatement(x) || ts.isThrowStatement(x) || isRefusalNode(x)) {
        denies = true;
        return;
      }
      x.forEachChild(walk);
    };
    walk(stmt);
    return denies;
  };
  const nodeHasPrivGate = (node) => {
    let found = false;
    const walk = (n) => {
      if (found) return;
      if (ts.isCallExpression(n)) {
        const callee = n.expression;
        const name = ts.isIdentifier(callee)
          ? callee.text
          : ts.isPropertyAccessExpression(callee)
            ? callee.name.text
            : "";
        if (AUTHZ_PRIV_CALL.test(name)) {
          found = true;
          return;
        }
      }
      if (ts.isIfStatement(n)) {
        let hasPrivField = false;
        const walkTest = (t) => {
          if (hasPrivField) return;
          if (ts.isPropertyAccessExpression(t) && AUTHZ_PRIV_FIELD.test(t.name.text)) {
            hasPrivField = true;
            return;
          }
          t.forEachChild(walkTest);
        };
        walkTest(n.expression);
        if (hasPrivField && (isDenyBranch(n.thenStatement) || isDenyBranch(n.elseStatement))) {
          found = true;
          return;
        }
      }
      n.forEachChild(walk);
    };
    if (node) walk(node);
    return found;
  };
  const nodeReadsInput = (node) => {
    let found = false;
    const walk = (n) => {
      if (found) return;
      if (ts.isPropertyAccessExpression(n) && AUTHZ_INPUT_PROPS.has(n.name.text)) {
        found = true;
        return;
      }
      n.forEachChild(walk);
    };
    if (node) walk(node);
    return found;
  };
  const stmtList = (s) => (ts.isBlock(s) ? Array.from(s.statements) : [s]);
  const isNextCall = (expr) => {
    const ex = unwrapAwait(expr);
    return ts.isCallExpression(ex) && ts.isIdentifier(ex.expression) && ex.expression.text === "next";
  };
  const isPassThrough = (stmts) => {
    if (!stmts.length) return false;
    const last = stmts[stmts.length - 1];
    if (ts.isReturnStatement(last)) {
      if (!last.expression) {
        if (stmts.length >= 2) {
          const prev = stmts[stmts.length - 2];
          if (ts.isExpressionStatement(prev) && isNextCall(prev.expression)) return true;
        }
        return false;
      }
      const ex = unwrapAwait(last.expression);
      if (ex.kind === ts.SyntaxKind.TrueKeyword) return true;
      if (isNextCall(ex)) return true;
    }
    return false;
  };
  const isRefusal = (stmts) => {
    let refused = false;
    const walk = (n) => {
      if (refused) return;
      if (isRefusalNode(n)) {
        refused = true;
        return;
      }
      n.forEachChild(walk);
    };
    for (const s of stmts) walk(s);
    return refused;
  };
  const hasIdent = (expr, name) => {
    let ok = false;
    const w = (x) => {
      if (ok) return;
      if (ts.isIdentifier(x) && x.text === name) {
        const p = x.parent;
        if (p && ts.isPropertyAccessExpression(p) && p.name === x) return;
        ok = true;
        return;
      }
      x.forEachChild(w);
    };
    w(expr);
    return ok;
  };
  const comparesIdent = (nodes, name) => {
    let hit = false;
    const walk = (n) => {
      if (hit) return;
      if (
        ts.isBinaryExpression(n) &&
        [
          ts.SyntaxKind.EqualsEqualsToken,
          ts.SyntaxKind.EqualsEqualsEqualsToken,
          ts.SyntaxKind.ExclamationEqualsToken,
          ts.SyntaxKind.ExclamationEqualsEqualsToken,
        ].includes(n.operatorToken.kind)
      ) {
        if (hasIdent(n.left, name) || hasIdent(n.right, name)) {
          hit = true;
          return;
        }
      }
      if (ts.isCallExpression(n)) {
        const txt = n.expression.getText(sf);
        if (/timingSafeEqual|constantTime|secureCompare/i.test(txt)) {
          for (const a of n.arguments) {
            if (hasIdent(a, name)) {
              hit = true;
              return;
            }
          }
        }
      }
      n.forEachChild(walk);
    };
    for (const nd of nodes) walk(nd);
    return hit;
  };
  const mwRefName = (arg) => {
    arg = unwrap(arg);
    if (ts.isIdentifier(arg)) return arg.text;
    if (ts.isPropertyAccessExpression(arg)) return arg.name.text;
    if (ts.isCallExpression(arg)) {
      const callee = arg.expression;
      if (ts.isIdentifier(callee)) return callee.text;
      if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
    }
    return "";
  };

  const imports = [];
  const mcpTransportNames = new Set();
  const httpModules = new Set();
  const httpServerNames = new Set();
  const emptyEnvVars = new Set();
  const routers = [];
  const routerNames = new Set();
  const uses = [];
  const routes = [];
  const funcs = [];
  const unsetGates = [];
  const mcpListens = [];
  let fileMentionsAuth = false;

  const isCreateServerCall = (expr) => {
    const e = unwrap(expr);
    if (!ts.isCallExpression(e)) return false;
    const callee = unwrap(e.expression);
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === "createServer") {
      const recv = unwrap(callee.expression);
      return ts.isIdentifier(recv) && httpModules.has(recv.text);
    }
    return ts.isIdentifier(callee) && callee.text === "createServer" && httpModules.has("createServer");
  };

  const recordMcpTransportRequire = (mod, decl) => {
    if (/^@modelcontextprotocol\/sdk/.test(mod) && ts.isObjectBindingPattern(decl.name)) {
      for (const el of decl.name.elements) {
        const orig = el.propertyName ? el.propertyName.getText(sf) : el.name.getText(sf);
        if (orig === "SSEServerTransport" || orig === "StreamableHTTPServerTransport") {
          mcpTransportNames.add(el.name.getText(sf));
        }
      }
    }
  };

  const collectMw = (args) => {
    const mwNames = [];
    let mwAuth = false;
    let mwPriv = false;
    for (const ma of args) {
      const u = unwrap(ma);
      if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        if (nodeMentionsAuth(u.body)) {
          mwAuth = true;
          fileMentionsAuth = true;
        }
        if (nodeHasPrivGate(u.body)) mwPriv = true;
      } else {
        const nm = mwRefName(u);
        if (nm) mwNames.push(nm);
        if (AUTHZ_WORD.test(nm)) fileMentionsAuth = true;
      }
    }
    return { mwNames, mwAuth, mwPriv };
  };

  const pushRoute = (target, method, rPath, line, mwNames, mwAuth, mwPriv, handlerArg) => {
    const isInlineFn =
      ts.isArrowFunction(handlerArg) ||
      ts.isFunctionExpression(handlerArg) ||
      ts.isMethodDeclaration(handlerArg);
    const hMentionsAuth = mwAuth || (isInlineFn && nodeMentionsAuth(handlerArg.body));
    if (hMentionsAuth) fileMentionsAuth = true;
    routes.push({
      target,
      method,
      path: rPath,
      line,
      snippet: lineText(line),
      comment: commentNear(line),
      mw_names: mwNames,
      handler_name: !isInlineFn && ts.isIdentifier(handlerArg) ? handlerArg.text : null,
      handler_line: lineOf(handlerArg),
      handler_snippet: lineText(lineOf(handlerArg)),
      handler_mentions_auth: hMentionsAuth,
      handler_has_priv_gate: mwPriv || (isInlineFn && nodeHasPrivGate(handlerArg.body)),
      handler_reads_input: isInlineFn && nodeReadsInput(handlerArg.body),
    });
  };

  // Module-level declarations only: do not recurse into nested function/block scopes.
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier)) {
      const mod = st.moduleSpecifier.text;
      imports.push(mod);
      const clause = st.importClause;
      if (/^(?:node:)?https?$/.test(mod) && clause) {
        if (clause.name) httpModules.add(clause.name.text);
        if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
          httpModules.add(clause.namedBindings.name.text);
        } else if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            if ((el.propertyName ?? el.name).text === "createServer") {
              httpModules.add(el.name.text === "createServer" ? "createServer" : el.name.text);
            }
          }
        }
      }
      if (/^@modelcontextprotocol\/sdk/.test(mod) && clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const el of clause.namedBindings.elements) {
          const orig = (el.propertyName ?? el.name).text;
          if (orig === "SSEServerTransport" || orig === "StreamableHTTPServerTransport") {
            mcpTransportNames.add(el.name.text);
          }
        }
      }
      continue;
    }
    if (ts.isVariableStatement(st)) {
      const isConst = (st.declarationList.flags & ts.NodeFlags.Const) !== 0;
      for (const d of st.declarationList.declarations) {
        if (!d.initializer) continue;
        const init = unwrap(d.initializer);
        if (
          ts.isCallExpression(init) &&
          ts.isIdentifier(init.expression) &&
          init.expression.text === "require" &&
          init.arguments.length >= 1
        ) {
          const mod = strLit(init.arguments[0]);
          if (mod) {
            imports.push(mod);
            if (/^(?:node:)?https?$/.test(mod)) {
              if (ts.isIdentifier(d.name)) httpModules.add(d.name.text);
              else if (ts.isObjectBindingPattern(d.name)) {
                for (const el of d.name.elements) {
                  const orig = el.propertyName ? el.propertyName.getText(sf) : el.name.getText(sf);
                  if (orig === "createServer") httpModules.add(el.name.getText(sf));
                }
              }
            }
            recordMcpTransportRequire(mod, d);
          }
        }
        if (!ts.isIdentifier(d.name)) continue;
        const name = d.name.text;
        if (AUTHZ_SECRET_NAME.test(name) && isEmptyEnvInit(init)) {
          emptyEnvVars.add(name);
        }
        if (isConst) {
          const hv = hostFromExpr(init);
          if (hv !== null) constStrings.set(name, hv);
        }
        if (isCreateServerCall(init)) {
          httpServerNames.add(name);
        }
        let fw = null;
        let kind = null;
        if (ts.isCallExpression(init)) {
          const ct = calleeText(init);
          if (ct === "express") {
            fw = "express";
            kind = "app";
          } else if (ct === "express.Router" || ct === "Router") {
            fw = "express";
            kind = "router";
          } else if (ct === "fastify" || ct === "Fastify") {
            fw = "fastify";
            kind = "app";
          }
        } else if (ts.isNewExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === "Hono") {
          fw = "hono";
          kind = "app";
        }
        if (fw) {
          routers.push({ name, kind, framework: fw, line: lineOf(d) });
          routerNames.add(name);
        }
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
          const mAuth = nodeMentionsAuth(init.body) || init.parameters.some((p) => AUTHZ_WORD.test(p.getText(sf)));
          if (mAuth) fileMentionsAuth = true;
          funcs.push({
            name,
            line: lineOf(d),
            mentions_auth: mAuth,
            has_priv_gate: nodeHasPrivGate(init.body),
            reads_input: nodeReadsInput(init.body),
          });
        }
      }
      continue;
    }
    if (ts.isFunctionDeclaration(st) && st.name && st.body) {
      const mAuth = nodeMentionsAuth(st.body) || st.parameters.some((p) => AUTHZ_WORD.test(p.getText(sf)));
      if (mAuth) fileMentionsAuth = true;
      funcs.push({
        name: st.name.text,
        line: lineOf(st),
        mentions_auth: mAuth,
        has_priv_gate: nodeHasPrivGate(st.body),
        reads_input: nodeReadsInput(st.body),
      });
    }
  }

  const checkUnsetInFn = (fn, fnName) => {
    if (!fn.body || !ts.isBlock(fn.body)) return;
    const localEmpty = new Set(emptyEnvVars);
    for (const p of fn.parameters) {
      for (const nm of bindingNames(p.name)) localEmpty.delete(nm);
    }
    const scanBlock = (stmts, emptySet) => {
      const curEmpty = new Set(emptySet);
      for (let i = 0; i < stmts.length; i++) {
        const st = stmts[i];
        if (ts.isVariableStatement(st)) {
          for (const decl of st.declarationList.declarations) {
            if (ts.isIdentifier(decl.name)) {
              const nm = decl.name.text;
              if (AUTHZ_SECRET_NAME.test(nm) && isEmptyEnvInit(decl.initializer)) {
                curEmpty.add(nm);
              } else {
                curEmpty.delete(nm);
              }
            } else {
              for (const nm of bindingNames(decl.name)) curEmpty.delete(nm);
            }
          }
          continue;
        }
        if (ts.isTryStatement(st)) {
          scanBlock(Array.from(st.tryBlock.statements), curEmpty);
          if (st.catchClause) scanBlock(Array.from(st.catchClause.block.statements), curEmpty);
          if (st.finallyBlock) scanBlock(Array.from(st.finallyBlock.statements), curEmpty);
          continue;
        }
        if (!ts.isIfStatement(st)) continue;
        let test = unwrap(st.expression);
        let unsetFirst = false;
        if (ts.isPrefixUnaryExpression(test) && test.operator === ts.SyntaxKind.ExclamationToken) {
          test = unwrap(test.operand);
          unsetFirst = true;
        }
        const thenStmts = stmtList(st.thenStatement);
        const elseStmts = st.elseStatement ? stmtList(st.elseStatement) : [];
        if (ts.isIdentifier(test) && AUTHZ_SECRET_NAME.test(test.text) && curEmpty.has(test.text)) {
          const secretName = test.text;
          if (unsetFirst) {
            const rest = stmts.slice(i + 1);
            if (isPassThrough(thenStmts) && !isRefusal(thenStmts) && isRefusal(rest) && comparesIdent(rest, secretName)) {
              unsetGates.push({
                func_name: fnName,
                func_line: lineOf(fn),
                func_snippet: lineText(lineOf(fn)),
                if_line: lineOf(st),
                if_snippet: lineText(lineOf(st)),
                secret_name: secretName,
              });
            }
          } else if (!isRefusal(elseStmts) && isRefusal(thenStmts) && comparesIdent(thenStmts, secretName)) {
            unsetGates.push({
              func_name: fnName,
              func_line: lineOf(fn),
              func_snippet: lineText(lineOf(fn)),
              if_line: lineOf(st),
              if_snippet: lineText(lineOf(st)),
              secret_name: secretName,
            });
          }
        }
        scanBlock(thenStmts, curEmpty);
        if (elseStmts.length) scanBlock(elseStmts, curEmpty);
      }
    };
    scanBlock(Array.from(fn.body.statements), localEmpty);
  };

  const visitCalls = (n) => {
    if (isFunctionLike(n) && n.body) {
      let fnName = "<anonymous>";
      if (ts.isFunctionDeclaration(n) && n.name) fnName = n.name.text;
      else if (ts.isVariableDeclaration(n.parent) && ts.isIdentifier(n.parent.name)) fnName = n.parent.name.text;
      checkUnsetInFn(n, fnName);
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const targetExpr = unwrap(n.expression.expression);
      const target = targetExpr.getText(sf);
      const method = n.expression.name.text;
      const line = lineOf(n);

      if ((method === "use" || (method === "route" && n.arguments.length >= 2 && ts.isIdentifier(unwrap(n.arguments[1])))) && routerNames.has(target)) {
        const args = Array.from(n.arguments);
        let prefix = null;
        let startIdx = 0;
        const firstStr = strLit(args[0]);
        if (firstStr !== null) {
          prefix = firstStr;
          startIdx = 1;
        }
        const mwArgs = [];
        const mountedRouters = [];
        for (let i = startIdx; i < args.length; i++) {
          const a = unwrap(args[i]);
          if (ts.isIdentifier(a) && routerNames.has(a.text)) {
            mountedRouters.push(a.text);
          } else {
            mwArgs.push(args[i]);
          }
        }
        const { mwNames, mwAuth, mwPriv } = collectMw(mwArgs);
        if (mountedRouters.length > 0) {
          for (const mounted of mountedRouters) {
            uses.push({
              target,
              prefix,
              mw_names: mwNames,
              mounted,
              has_auth_inline: mwAuth,
              has_priv_inline: mwPriv,
              line,
            });
          }
        } else {
          uses.push({
            target,
            prefix,
            mw_names: mwNames,
            mounted: null,
            has_auth_inline: mwAuth,
            has_priv_inline: mwPriv,
            line,
          });
        }
      } else if (AUTHZ_METHODS.has(method) && routerNames.has(target) && n.arguments.length >= 2) {
        const p = strLit(n.arguments[0]);
        if (p !== null) {
          const args = Array.from(n.arguments).slice(1);
          const handlerArg = unwrap(args[args.length - 1]);
          const { mwNames, mwAuth, mwPriv } = collectMw(args.slice(0, -1));
          pushRoute(target, method.toUpperCase(), p, line, mwNames, mwAuth, mwPriv, handlerArg);
        }
      } else if (method === "route" && routerNames.has(target) && n.arguments.length === 1 && ts.isObjectLiteralExpression(unwrap(n.arguments[0]))) {
        const obj = unwrap(n.arguments[0]);
        let rMethods = ["ANY"];
        let rPath = null;
        let handlerArg = null;
        const hookItems = [];
        for (const prop of obj.properties) {
          if (ts.isPropertyAssignment(prop)) {
            const k = propertyName(prop.name);
            if (k === "method") {
              const init = unwrap(prop.initializer);
              if (ts.isArrayLiteralExpression(init)) {
                const ms = init.elements.map((el) => strLit(el)).filter((s) => s !== null).map((s) => s.toUpperCase());
                rMethods = ms.length ? ms : ["ANY"];
              } else {
                rMethods = [(strLit(init) ?? "ANY").toUpperCase()];
              }
            } else if (k === "url") rPath = strLit(prop.initializer);
            else if (k === "handler") handlerArg = unwrap(prop.initializer);
            else if (k === "preHandler" || k === "onRequest") {
              const items = ts.isArrayLiteralExpression(unwrap(prop.initializer))
                ? Array.from(unwrap(prop.initializer).elements)
                : [prop.initializer];
              hookItems.push(...items);
            }
          } else if (ts.isMethodDeclaration(prop) && propertyName(prop.name) === "handler") {
            handlerArg = prop;
          }
        }
        if (rPath !== null && handlerArg !== null) {
          const { mwNames, mwAuth, mwPriv } = collectMw(hookItems);
          for (const rMethod of rMethods) {
            pushRoute(target, rMethod, rPath, line, mwNames, mwAuth, mwPriv, handlerArg);
          }
        }
      } else if (
        method === "listen" &&
        mcpTransportNames.size > 0 &&
        (routerNames.has(target) || httpServerNames.has(target) || isCreateServerCall(targetExpr))
      ) {
        const listenTarget = routerNames.has(target) || httpServerNames.has(target) ? target : "";
        if (n.arguments.length === 1) {
          const first = unwrap(n.arguments[0]);
          if (ts.isObjectLiteralExpression(first)) {
            for (const prop of first.properties) {
              if (ts.isPropertyAssignment(prop) && propertyName(prop.name) === "host") {
                const host = hostFromExpr(prop.initializer);
                if (host !== null && !AUTHZ_LOOPBACK.has(host.toLowerCase())) {
                  mcpListens.push({ line, snippet: lineText(line), host, target: listenTarget });
                }
              }
            }
          } else {
            mcpListens.push({ line, snippet: lineText(line), host: "::", target: listenTarget });
          }
        } else if (n.arguments.length >= 2) {
          const host = hostFromExpr(n.arguments[1]);
          if (host !== null && !AUTHZ_LOOPBACK.has(host.toLowerCase())) {
            mcpListens.push({ line, snippet: lineText(line), host, target: listenTarget });
          }
        }
      }
    } else if (
      ts.isCallExpression(n) &&
      mcpTransportNames.size > 0 &&
      ts.isIdentifier(n.expression) &&
      n.expression.text === "serve" &&
      n.arguments.length >= 1 &&
      ts.isObjectLiteralExpression(unwrap(n.arguments[0]))
    ) {
      const obj = unwrap(n.arguments[0]);
      for (const prop of obj.properties) {
        if (ts.isPropertyAssignment(prop) && propertyName(prop.name) === "hostname") {
          const host = hostFromExpr(prop.initializer);
          if (host !== null && !AUTHZ_LOOPBACK.has(host.toLowerCase())) {
            mcpListens.push({ line: lineOf(n), snippet: lineText(lineOf(n)), host, target: "" });
          }
        }
      }
    }
    n.forEachChild(visitCalls);
  };
  sf.forEachChild(visitCalls);

  return {
    imports,
    routers,
    uses,
    routes,
    funcs,
    unset_gates: unsetGates,
    mcp_listens: mcpListens,
    file_mentions_auth: fileMentionsAuth,
  };
}

if (input.mode === "guards") {
  process.stdout.write(JSON.stringify(guardFacts(input.files)));
  return;
}
if (input.mode === "authz") {
  process.stdout.write(JSON.stringify(authzFacts(input.files)));
  return;
}

// Every path the compiler touches, reported so rowan2.resolve_ts can tell when a cached
// result is stale: files it read or probed (each config in an extends chain, package.json
// files, type declarations wherever module resolution finds them, and probes that found
// nothing), and directories it listed. All of it goes through ts.sys, which the compiler
// host and config parser call late, so wrapping it here sees every access. Only regular
// files are read: a config that is a FIFO or a link to /dev/zero reads as missing.
const touched = new Set();
const listed = new Set();
for (const name of ["fileExists", "directoryExists", "realpath"]) {
  const real = ts.sys[name];
  ts.sys[name] = (p) => {
    touched.add(path.resolve(p));
    return real.call(ts.sys, p);
  };
}
const realReadFile = ts.sys.readFile;
ts.sys.readFile = (p, encoding) => {
  touched.add(path.resolve(p));
  let st;
  try {
    st = fs.statSync(p);
  } catch {
    return undefined;
  }
  return st.isFile() ? realReadFile.call(ts.sys, p, encoding) : undefined;
};
const realGetDirectories = ts.sys.getDirectories;
ts.sys.getDirectories = (p) => {
  listed.add(path.resolve(p));
  return realGetDirectories.call(ts.sys, p);
};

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
    if (!ts.sys.fileExists(file)) continue;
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
const fnMeta = new Map(); // `${file}\0${qualname}` -> {node, sf, off, table}
const classes = new Map(); // class node -> {file, qualname, line} of its implicit constructor
const byName = new Map(); // name -> [declared entries], for the name-match fallback
const kinds = new Set(); // repo class and interface declarations, for subclass overrides
const tableOf = new Map(); // repo-relative file -> its table
// Callees that may be a model or agent call, as rowan2.agents._ENTRY lists Python's.
const MODEL_CALLS = new Set([
  "generateText", "streamText", "generate", "stream", "invoke", "streamEvents", "run", "create",
  "toolRunner",
]);
const modelCalls = []; // {table, node, off}: the calls the tools table describes (Agent tools)
const mcpHandlerExprs = []; // handler expressions passed to MCP server.tool/registerTool/setRequestHandler

function unwrapParens(expr) {
  while (ts.isParenthesizedExpression(expr)) expr = expr.expression;
  return expr;
}

function stripAwait(expr) {
  expr = unwrapParens(expr);
  while (ts.isAwaitExpression(expr)) expr = unwrapParens(expr.expression);
  return expr;
}

const IDENT_KEY = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const PROTO_KEYS = new Set([
  "__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty",
  "isPrototypeOf", "propertyIsEnumerable", "toLocaleString",
  "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__",
]);
const safeFieldKey = (k) => k !== null && IDENT_KEY.test(k) && !PROTO_KEYS.has(k);
const MUTATING_METHODS = new Set(["push", "unshift", "splice", "add", "set", "fill", "copyWithin"]);
const SAFE_CROSS_ARG_FUNCS = new Set([
  "String", "Number", "Boolean", "parseInt", "parseFloat",
  "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI",
  "Array.isArray",
  "Object.keys", "Object.values", "Object.entries", "Object.freeze", "Object.assign",
]);
const SAFE_CROSS_ARG_PREFIXES = ["console.", "path.", "Math.", "JSON.", "fs.", "fsPromises.", "Buffer.", "Promise."];
function isSafeCrossArgCall(e, sf) {
  const txt = e.expression.getText(sf).replace(/\s+/g, "");
  if (SAFE_CROSS_ARG_FUNCS.has(txt)) return true;
  return SAFE_CROSS_ARG_PREFIXES.some((p) => txt.startsWith(p));
}

// Per-file object-literal field spans and per-function field-sensitivity facts.
function collectObjectFields(sf, off, fnNodes, callKeys, table) {
  const objSpans = new Map(); // ObjectLiteralExpression -> [startByte, endByte]
  const objBySpan = new Map(); // `${s}:${e}` -> entries

  function recordObj(node) {
    const entries = [];
    const seen = new Set();
    for (const p of node.properties) {
      if (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) return;
      if (p.name && ts.isComputedPropertyName(p.name)) return;
      const k = propertyName(p.name);
      if (!safeFieldKey(k) || seen.has(k)) return;
      seen.add(k);
      const val = unwrapParens(ts.isPropertyAssignment(p) ? p.initializer : p.name);
      entries.push([k, off.byte(val.getStart(sf)), off.byte(val.getEnd())]);
    }
    const span = [off.byte(node.getStart(sf)), off.byte(node.getEnd())];
    objSpans.set(node, span);
    const key = `${span[0]}:${span[1]}`;
    if (!objBySpan.has(key)) {
      objBySpan.set(key, entries);
      table.objects.push([span[0], span[1], entries]);
    }
    let outer = node;
    while (outer.parent && ts.isParenthesizedExpression(outer.parent)) outer = outer.parent;
    if (outer !== node) {
      const ospan = [off.byte(outer.getStart(sf)), off.byte(outer.getEnd())];
      const okey = `${ospan[0]}:${ospan[1]}`;
      if (!objBySpan.has(okey)) {
        objBySpan.set(okey, entries);
        table.objects.push([ospan[0], ospan[1], entries]);
      }
    }
  }

  function scanObjects(node) {
    if (ts.isTypeNode(node)) return;
    if (ts.isObjectLiteralExpression(node)) recordObj(node);
    node.forEachChild(scanObjects);
  }
  sf.forEachChild(scanObjects);

  function isSkippedIdent(n) {
    const p = n.parent;
    if (!p) return true;
    if (ts.isPropertyAccessExpression(p) && p.name === n) return true;
    if (ts.isPropertyAssignment(p) && p.name === n) return true;
    if (
      (ts.isMethodDeclaration(p) || ts.isMethodSignature(p) ||
        ts.isPropertyDeclaration(p) || ts.isPropertySignature(p) ||
        ts.isGetAccessorDeclaration(p) || ts.isSetAccessorDeclaration(p)) &&
      p.name === n
    ) return true;
    if (ts.isBindingElement(p) && p.propertyName === n) return true;
    if (ts.isVariableDeclaration(p) && p.name === n) return true;
    if (ts.isParameter(p) && p.name === n) return true;
    if ((ts.isFunctionDeclaration(p) || ts.isFunctionExpression(p) || ts.isClassDeclaration(p) || ts.isClassExpression(p)) && p.name === n) return true;
    if (ts.isLabeledStatement(p) && p.label === n) return true;
    if ((ts.isBreakStatement(p) || ts.isContinueStatement(p)) && p.label === n) return true;
    if (ts.isImportClause(p) || ts.isImportSpecifier(p) || ts.isNamespaceImport(p) || ts.isExportSpecifier(p)) return true;
    return false;
  }

  function isDestructuringWrite(expr) {
    let cur = expr;
    while (cur.parent) {
      const p = cur.parent;
      if (ts.isParenthesizedExpression(p)) { cur = p; continue; }
      if (ts.isArrayLiteralExpression(p) || ts.isObjectLiteralExpression(p)) { cur = p; continue; }
      if (ts.isPropertyAssignment(p) && p.initializer === cur) { cur = p; continue; }
      if (ts.isShorthandPropertyAssignment(p) && p.name === cur) { cur = p; continue; }
      if (ts.isSpreadAssignment(p) || ts.isSpreadElement(p)) { cur = p; continue; }
      if (isAssignment(p) && unwrapParens(p.left) === cur) return true;
      if ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.initializer === cur) return true;
      return false;
    }
    return false;
  }

  function isWriteTarget(node) {
    let cur = node;
    while (cur.parent && ts.isParenthesizedExpression(cur.parent)) cur = cur.parent;
    const p = cur.parent;
    if (!p) return false;
    if (isAssignment(p) && unwrapParens(p.left) === cur) return true;
    if (
      (ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) &&
      [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(p.operator)
    ) return true;
    if (ts.isDeleteExpression(p)) return true;
    if ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.initializer === cur) return true;
    return isDestructuringWrite(cur);
  }

  function isPureTest(cur) {
    let node = cur;
    let sawTestOp = false;
    while (node.parent) {
      const p = node.parent;
      if (ts.isParenthesizedExpression(p)) { node = p; continue; }
      if (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken) {
        sawTestOp = true; node = p; continue;
      }
      if (ts.isTypeOfExpression(p)) return true;
      if (ts.isBinaryExpression(p)) {
        const op = p.operatorToken.kind;
        if (
          [
            ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken,
            ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken,
          ].includes(op)
        ) {
          const other = unwrapParens(p.left === node ? p.right : p.left);
          if (other.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(other) && other.text === "undefined")) {
            return true;
          }
          return false;
        }
        if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
          node = p; continue;
        }
        return false;
      }
      if (ts.isConditionalExpression(p) && p.condition === node) return true;
      if ((ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p)) && p.expression === node) return true;
      return sawTestOp;
    }
    return false;
  }

  function outerParens(node) {
    let cur = node;
    while (cur.parent && ts.isParenthesizedExpression(cur.parent)) cur = cur.parent;
    return cur;
  }

  function destrPatternInfo(pattern) {
    const seeds = [];
    for (const el of pattern.elements) {
      if (el.dotDotDotToken) return null;
      const pname = el.propertyName;
      if (pname && ts.isComputedPropertyName(pname)) return null;
      const key = pname ? propertyName(pname) : (ts.isIdentifier(el.name) ? el.name.text : null);
      if (!safeFieldKey(key)) return null;
      for (const bn of bindingNames(el.name)) seeds.push([bn, key]);
    }
    return seeds;
  }

  function hasComputedBinding(pattern) {
    if (!ts.isObjectBindingPattern(pattern) && !ts.isArrayBindingPattern(pattern)) return false;
    for (const el of pattern.elements) {
      if (ts.isOmittedExpression(el)) continue;
      if (el.propertyName && ts.isComputedPropertyName(el.propertyName)) return true;
      if (hasComputedBinding(el.name)) return true;
    }
    return false;
  }

  function destrDefaultEdges(pattern, out) {
    if (!ts.isObjectBindingPattern(pattern) && !ts.isArrayBindingPattern(pattern)) return;
    for (const el of pattern.elements) {
      if (ts.isOmittedExpression(el)) continue;
      if (el.initializer) {
        const targets = bindingNames(el.name);
        if (targets.length) out.push({ targets, rhsNodes: [el.initializer] });
      }
      destrDefaultEdges(el.name, out);
    }
  }

  function readIdents(node, excludeName = null) {
    const out = new Set();
    const walk = (n) => {
      if (ts.isTypeNode(n)) return;
      if (ts.isIdentifier(n)) {
        if (n.text !== excludeName && !isSkippedIdent(n)) out.add(n.text);
        return;
      }
      n.forEachChild(walk);
    };
    walk(node);
    return out;
  }

  function nodeContainsSpan(node, s, e) {
    return off.byte(node.getStart(sf)) <= s && e <= off.byte(node.getEnd());
  }

  for (const [fn, qualname] of fnNodes) {
    const body = fn.body;
    if (body === undefined) continue;
    let bail = false;
    const declCount = new Map();
    const writes = new Set();
    const occsByName = new Map(); // name -> [{node, nested}]

    const bumpDecl = (name) => declCount.set(name, (declCount.get(name) ?? 0) + 1);
    const paramNames = new Set();
    const plainParams = [];
    for (const p of fn.parameters) {
      if (ts.isIdentifier(p.name) && p.name.text === "this") continue;
      for (const n of bindingNames(p.name)) {
        paramNames.add(n);
        bumpDecl(n);
      }
      if (ts.isIdentifier(p.name) && !p.dotDotDotToken) plainParams.push(p.name.text);
    }

    const walkBody = (n, nested) => {
      if (bail || ts.isTypeNode(n)) return;
      if (ts.isWithStatement(n)) { bail = true; return; }
      if (ts.isCallExpression(n) && ts.isIdentifier(unwrapParens(n.expression)) && unwrapParens(n.expression).text === "eval") {
        bail = true; return;
      }
      if (ts.isIdentifier(n) && n.text === "arguments" && !isSkippedIdent(n)) {
        bail = true; return;
      }
      if (isFunctionLike(n)) {
        if (n.name !== undefined && ts.isIdentifier(n.name)) bumpDecl(n.name.text);
        for (const p of n.parameters) {
          bindingNames(p.name).forEach(bumpDecl);
          if (p.initializer !== undefined) walkBody(p.initializer, true);
          for (const dec of ts.canHaveDecorators(p) ? (ts.getDecorators(p) ?? []) : []) {
            walkBody(dec, true);
          }
        }
        if (n.body !== undefined) n.body.forEachChild((c) => walkBody(c, true));
        return;
      }
      if (ts.isVariableDeclaration(n)) bindingNames(n.name).forEach(bumpDecl);
      else if (ts.isCatchClause(n) && n.variableDeclaration) bindingNames(n.variableDeclaration.name).forEach(bumpDecl);
      else if ((ts.isClassDeclaration(n) || ts.isClassExpression(n)) && n.name) {
        bumpDecl(n.name.text);
        n.forEachChild((c) => walkBody(c, true));
        return;
      }
      else if (isAssignment(n)) targetNames(n.left).forEach((x) => writes.add(x));
      else if (
        (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
        [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(n.operator)
      ) {
        targetNames(n.operand).forEach((x) => writes.add(x));
      } else if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) {
        targetNames(n.initializer).forEach((x) => writes.add(x));
      }
      if (ts.isIdentifier(n) && !isSkippedIdent(n)) {
        if (!occsByName.has(n.text)) occsByName.set(n.text, []);
        occsByName.get(n.text).push({ node: n, nested });
      }
      n.forEachChild((c) => walkBody(c, nested));
    };
    for (const p of fn.parameters) {
      if (p.initializer !== undefined) walkBody(p.initializer, false);
      for (const dec of ts.canHaveDecorators(p) ? (ts.getDecorators(p) ?? []) : []) {
        walkBody(dec, false);
      }
    }
    body.forEachChild((c) => walkBody(c, false));
    if (bail) continue;

    // Collect top-level (non-nested) single-use object locals, call locals, and destructured calls.
    const singleObjRows = [];
    const callLocals = []; // {name, callSpan, decl}
    const directDestrCalls = []; // {callSpan, decl, seeds}

    const scanDecls = (n) => {
      if (ts.isTypeNode(n) || isFunctionLike(n) || ts.isClassDeclaration(n) || ts.isClassExpression(n)) return;
      if (ts.isVariableDeclaration(n) && n.initializer !== undefined) {
        const initRaw = unwrapParens(n.initializer);
        if (ts.isIdentifier(n.name)) {
          const name = n.name.text;
          if (!paramNames.has(name) && declCount.get(name) === 1 && !writes.has(name)) {
            if (objSpans.has(initRaw)) {
              const occs = occsByName.get(name) ?? [];
              if (occs.length === 1 && !occs[0].nested) {
                const cur = outerParens(occs[0].node);
                const up = cur.parent;
                const ok =
                  !isWriteTarget(cur) &&
                  !(up && ts.isPropertyAccessExpression(up) && up.expression === cur) &&
                  !(up && ts.isElementAccessExpression(up) && up.expression === cur) &&
                  !(up && (ts.isShorthandPropertyAssignment(up) || ts.isSpreadAssignment(up) || ts.isSpreadElement(up)));
                if (ok) {
                  const [os, oe] = objSpans.get(initRaw);
                  singleObjRows.push([off.byte(occs[0].node.getStart(sf)), off.byte(occs[0].node.getEnd()), os, oe]);
                }
              }
            } else {
              const stripped = stripAwait(initRaw);
              if (ts.isCallExpression(stripped) || ts.isNewExpression(stripped)) {
                callLocals.push({
                  name,
                  callSpan: [off.byte(stripped.getStart(sf)), off.byte(stripped.getEnd())],
                  decl: n,
                });
              }
            }
          }
        } else if (ts.isObjectBindingPattern(n.name)) {
          const stripped = stripAwait(initRaw);
          if (ts.isCallExpression(stripped) || ts.isNewExpression(stripped)) {
            const seeds = hasComputedBinding(n.name) ? null : destrPatternInfo(n.name);
            if (seeds && seeds.length) {
              directDestrCalls.push({
                callSpan: [off.byte(stripped.getStart(sf)), off.byte(stripped.getEnd())],
                decl: n,
                seeds,
              });
            }
          }
        }
      }
      n.forEachChild(scanDecls);
    };
    body.forEachChild(scanDecls);

    // Analyze usage of one tracked object variable (`param` or `call_local`).
    function analyzeTracked(name) {
      let mutated = declCount.get(name) > 1 || writes.has(name);
      let path2Clean = !mutated;
      const propSinks = [];
      const passedTo = [];
      const seeds = [];
      const destrDecls = new Set();

      for (const { node: occ } of occsByName.get(name) ?? []) {
        const cur = outerParens(occ);
        const up = cur.parent;
        if (!up) { mutated = true; path2Clean = false; continue; }

        // Case 1: static property read
        let key = null;
        if (ts.isPropertyAccessExpression(up) && up.expression === cur) {
          key = safeFieldKey(up.name.text) ? up.name.text : null;
        } else if (
          ts.isElementAccessExpression(up) && up.expression === cur &&
          (ts.isStringLiteral(unwrapParens(up.argumentExpression)) || ts.isNoSubstitutionTemplateLiteral(unwrapParens(up.argumentExpression)))
        ) {
          const k = unwrapParens(up.argumentExpression).text;
          key = safeFieldKey(k) ? k : null;
        }
        if (key !== null) {
          // Walk outer access chain to reject writes, nested calls, Object.assign, or mutated aliases.
          let top = up;
          let bad = isWriteTarget(top);
          while (!bad && top.parent) {
            const tp = top.parent;
            if (ts.isParenthesizedExpression(tp)) { top = tp; continue; }
            if (ts.isCallExpression(tp) && tp.expression === top) { bad = true; break; }
            if ((ts.isPropertyAccessExpression(tp) || ts.isElementAccessExpression(tp)) && tp.expression === top) {
              if (isWriteTarget(tp)) { bad = true; break; }
              top = tp;
              continue;
            }
            if (
              top === up &&
              ts.isCallExpression(tp) &&
              ts.isPropertyAccessExpression(unwrapParens(tp.expression)) &&
              unwrapParens(tp.expression).name.text === "assign" &&
              ts.isIdentifier(unwrapParens(unwrapParens(tp.expression).expression)) &&
              unwrapParens(unwrapParens(tp.expression).expression).text === "Object" &&
              tp.arguments[0] === top
            ) { bad = true; break; }
            if (
              top === up &&
              ts.isVariableDeclaration(tp) &&
              ts.isIdentifier(tp.name) &&
              writes.has(tp.name.text)
            ) { bad = true; break; }
            break;
          }
          if (bad) { mutated = true; path2Clean = false; continue; }
          propSinks.push([off.byte(up.getStart(sf)), off.byte(up.getEnd()), key]);
          continue;
        }

        // Case 2: object destructuring
        if (ts.isVariableDeclaration(up) && up.initializer === cur && ts.isObjectBindingPattern(up.name)) {
          const localSeeds = hasComputedBinding(up.name) ? null : destrPatternInfo(up.name);
          if (!localSeeds) {
            path2Clean = false;
          } else {
            seeds.push(...localSeeds);
            destrDecls.add(up);
          }
          continue;
        }

        // Case 3: pure read-only test
        if (isPureTest(cur)) continue;

        // Case 4: direct positional call argument
        if ((ts.isCallExpression(up) || ts.isNewExpression(up)) && callKeys.has(up)) {
          const args = up.arguments ?? [];
          const idx = args.indexOf(cur);
          if (idx >= 0 && !args.slice(0, idx + 1).some((a) => ts.isSpreadElement(a))) {
            const [line, col] = callKeys.get(up);
            passedTo.push([line, col, idx]);
            path2Clean = false;
            continue;
          }
        }

        // Case 5: anything else
        mutated = true;
        path2Clean = false;
      }

      return { mutated, passedTo, path2Clean, propSinks, seeds, destrDecls };
    }

    const paramInfos = plainParams.map((name) => ({ name, info: analyzeTracked(name) }));
    const localInfos = callLocals.map((cl) => ({ ...cl, info: analyzeTracked(cl.name) }));

    const needGraph =
      paramInfos.some((p) => p.info.path2Clean && (p.info.propSinks.length || p.info.seeds.length)) ||
      localInfos.some((l) => l.info.path2Clean && (l.info.propSinks.length || l.info.seeds.length)) ||
      directDestrCalls.length > 0;

    let rawEdges = []; // {targets, rhsNodes, declNode?}
    const nestedFnParams = new Map(); // name -> params[] ({names, rest})
    const dupNestedFns = new Set();
    const escapedNestedFns = new Set();
    const recordNestedFn = (name, fnLike) => {
      if (nestedFnParams.has(name)) {
        dupNestedFns.add(name);
        escapedNestedFns.add(name);
      }
      nestedFnParams.set(
        name,
        fnLike.parameters.map((p) => ({ names: bindingNames(p.name), rest: !!p.dotDotDotToken })),
      );
    };
    const bindCallToParams = (params, args) => {
      const hasSpread = args.some((a) => ts.isSpreadElement(a));
      if (hasSpread) {
        const allTargets = params.flatMap((p) => p.names);
        if (allTargets.length && args.length) rawEdges.push({ targets: allTargets, rhsNodes: args });
        return;
      }
      for (let i = 0; i < params.length; i++) {
        const p = params[i];
        if (!p.names.length) continue;
        if (p.rest) {
          const restArgs = args.slice(i);
          if (restArgs.length) rawEdges.push({ targets: p.names, rhsNodes: restArgs });
        } else if (i < args.length) {
          rawEdges.push({ targets: p.names, rhsNodes: [args[i]] });
        }
      }
    };

    if (needGraph) {
      const nestedFnCalls = []; // {name, args}
      const collectNested = (n) => {
        if (ts.isTypeNode(n)) return;
        if (ts.isFunctionDeclaration(n) && n.name) {
          recordNestedFn(n.name.text, n);
        } else if (ts.isMethodDeclaration(n) && n.name && ts.isIdentifier(n.name)) {
          recordNestedFn(n.name.text, n);
        } else if (
          (ts.isVariableDeclaration(n) || ts.isPropertyAssignment(n)) &&
          n.name && ts.isIdentifier(n.name) && n.initializer
        ) {
          const init = unwrapParens(n.initializer);
          if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
            recordNestedFn(n.name.text, init);
          }
        }
        n.forEachChild(collectNested);
      };
      body.forEachChild(collectNested);

      const walkGraph = (n) => {
        if (ts.isTypeNode(n)) return;
        if (ts.isVariableDeclaration(n) && n.initializer !== undefined) {
          const targets = bindingNames(n.name);
          if (targets.length) rawEdges.push({ targets, rhsNodes: [n.initializer], declNode: n });
          destrDefaultEdges(n.name, rawEdges);
        } else if (isAssignment(n)) {
          const targets = targetNames(n.left);
          if (targets.length) rawEdges.push({ targets, rhsNodes: [n.right] });
        } else if (ts.isForOfStatement(n) || ts.isForInStatement(n)) {
          const targets = ts.isVariableDeclarationList(n.initializer)
            ? n.initializer.declarations.flatMap((d) => bindingNames(d.name))
            : targetNames(n.initializer);
          if (targets.length) rawEdges.push({ targets, rhsNodes: [n.expression] });
        } else if (ts.isCallExpression(n)) {
          const callee = unwrapParens(n.expression);
          const args = n.arguments ?? [];
          if (ts.isIdentifier(callee) && nestedFnParams.has(callee.text)) {
            nestedFnCalls.push({ name: callee.text, args });
          } else if (ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) {
            const params = callee.parameters.map((p) => ({ names: bindingNames(p.name), rest: !!p.dotDotDotToken }));
            bindCallToParams(params, args);
          }
          if (ts.isPropertyAccessExpression(callee)) {
            const method = callee.name.text;
            const recv = callee.expression;
            if (MUTATING_METHODS.has(method)) {
              const targets = targetNames(recv);
              if (targets.length && args.length) rawEdges.push({ targets, rhsNodes: args });
            }
            if (ts.isIdentifier(unwrapParens(recv)) && unwrapParens(recv).text === "Object" && method === "assign" && args.length >= 2) {
              const targets = targetNames(args[0]);
              if (targets.length) rawEdges.push({ targets, rhsNodes: args.slice(1) });
            }
            for (let i = 0; i < args.length; i++) {
              const ua = unwrapParens(args[i]);
              if (ts.isArrowFunction(ua) || ts.isFunctionExpression(ua)) {
                const targets = ua.parameters.flatMap((p) => bindingNames(p.name));
                const rhs = [recv, ...args.filter((_, j) => j !== i)];
                if (targets.length) rawEdges.push({ targets, rhsNodes: rhs });
              }
            }
          } else {
            for (let i = 0; i < args.length; i++) {
              const ua = unwrapParens(args[i]);
              if (ts.isArrowFunction(ua) || ts.isFunctionExpression(ua)) {
                const targets = ua.parameters.flatMap((p) => bindingNames(p.name));
                const rhs = args.filter((_, j) => j !== i);
                if (targets.length && rhs.length) rawEdges.push({ targets, rhsNodes: rhs });
              }
            }
          }
          if (args.length >= 2 && !isSafeCrossArgCall(n, sf)) {
            for (let i = 0; i < args.length; i++) {
              const ua = unwrapParens(args[i]);
              if (ts.isIdentifier(ua)) {
                rawEdges.push({ targets: [ua.text], rhsNodes: args.filter((_, j) => j !== i) });
              }
            }
          }
        }
        if (ts.isIdentifier(n) && nestedFnParams.has(n.text) && !isSkippedIdent(n)) {
          const p = n.parent;
          const isDirectCallee = p && ts.isCallExpression(p) && unwrapParens(p.expression) === n;
          if (!isDirectCallee) escapedNestedFns.add(n.text);
        }
        n.forEachChild(walkGraph);
      };
      body.forEachChild(walkGraph);

      for (const { name, args } of nestedFnCalls) {
        if (dupNestedFns.has(name)) continue;
        bindCallToParams(nestedFnParams.get(name), args);
      }
    }

    function solveVarFields(excludeName, propSinks, seeds, ownDestrDecls) {
      const varFields = new Map();
      const add = (v, f) => {
        if (!varFields.has(v)) varFields.set(v, new Set());
        if (!varFields.get(v).has(f)) { varFields.get(v).add(f); return true; }
        return false;
      };
      const allReadFields = new Set();
      for (const [v, k] of seeds) { add(v, k); allReadFields.add(k); }
      for (const [, , k] of propSinks) allReadFields.add(k);

      const solvedEdges = [];
      for (const e of rawEdges) {
        if (e.declNode && ownDestrDecls.has(e.declNode)) continue;
        const reads = new Set();
        for (const r of e.rhsNodes) {
          for (const id of readIdents(r, excludeName)) {
            reads.add(id);
          }
          for (const [ps, pe, k] of propSinks) {
            if (nodeContainsSpan(r, ps, pe)) {
              for (const t of e.targets) add(t, k);
            }
          }
        }
        solvedEdges.push({ targets: e.targets, reads });
      }
      for (const gname of escapedNestedFns) {
        for (const p of nestedFnParams.get(gname) ?? []) {
          for (const t of p.names) for (const f of allReadFields) add(t, f);
        }
      }
      let changed = true;
      while (changed) {
        changed = false;
        for (const e of solvedEdges) {
          for (const r of e.reads) {
            const fs = varFields.get(r);
            if (!fs) continue;
            for (const f of fs) {
              for (const t of e.targets) if (add(t, f)) changed = true;
            }
          }
        }
      }
      return [...varFields.entries()]
        .map(([v, fs]) => [v, [...fs].sort()])
        .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    }

    const paramsRows = [];
    for (const { name, info } of paramInfos) {
      if (!info.mutated || info.path2Clean) {
        const vf = info.path2Clean ? solveVarFields(name, info.propSinks, info.seeds, info.destrDecls) : [];
        if (info.propSinks.length || info.passedTo.length || vf.length || !info.mutated) {
          paramsRows.push([name, info.mutated, info.passedTo, info.path2Clean, info.propSinks, vf]);
        }
      }
    }
    const callResultRows = [];
    for (const { name, callSpan, info } of localInfos) {
      if (info.path2Clean && (info.propSinks.length || info.seeds.length)) {
        const vf = solveVarFields(name, info.propSinks, info.seeds, info.destrDecls);
        callResultRows.push([callSpan[0], callSpan[1], name, info.propSinks, vf]);
      }
    }
    for (const { callSpan, decl, seeds } of directDestrCalls) {
      const vf = solveVarFields(null, [], seeds, new Set([decl]));
      if (vf.length) callResultRows.push([callSpan[0], callSpan[1], "", [], vf]);
    }
    if (singleObjRows.length || paramsRows.length || callResultRows.length) {
      table.fn_fields.push([qualname, singleObjRows, paramsRows, callResultRows]);
    }
  }
}

for (const rel of input.files) {
  const sf = program.getSourceFile(path.join(root, rel));
  if (sf === undefined) continue;
  const off = new Offsets(sf);
  const module = moduleName(rel);
  const table = {
    file: rel, funcs: [], params: [], variadic: [], calls: [], returns: [], spans: [], stores: [], tools: [],
    objects: [], fn_fields: [], mcp_sources: [],
  };
  const fnNodes = [];
  const callKeys = new Map();
  const used = new Set(); // qualnames in this file
  files.push(table);
  tableOf.set(rel, table);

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
      if (p.dotDotDotToken) table.variadic.push([qualname, pname]);
      const start = p.dotDotDotToken ? p.dotDotDotToken.getStart(sf) : p.name.getStart(sf);
      table.params.push([off.byte(start), qualname, pname]);
    }
    table.funcs.push([qualname, name, line, cls, params]);
    table.spans.push([off.byte(node.getStart(sf)), off.byte(node.getEnd()), qualname]);
    fnNodes.push([node, qualname]);
    const entry = { file: rel, qualname, line };
    declared.set(node, entry);
    fnMeta.set(`${rel}\0${qualname}`, { node, sf, off, table });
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

  // Store writes that rowan2.stores pairs with Python reads: [start, end, line, kind,
  // scope, names, shape, name], as rowan2.stores.Access has them. Each object literal
  // field is a write of its own ("prop", by field name); a value that is no literal is
  // one write whose names are not known ("prop" or "arg", as it is passed).
  function addWrite(value, kind, scope, names, shape, name) {
    const start = value.getStart(sf);
    const [line] = off.lineCol(start);
    table.stores.push([off.byte(start), off.byte(value.getEnd()), line, kind, scope, names, shape, name]);
  }

  function addFields(value, kind, scope, shape, name) {
    const obj = unwrap(value);
    if (!ts.isObjectLiteralExpression(obj)) return addWrite(value, kind, scope, null, shape, name);
    for (const p of obj.properties) {
      if (!ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p)) continue;
      const key = propertyName(p.name);
      const v = ts.isPropertyAssignment(p) ? p.initializer : p.name;
      if (key !== null) addWrite(v, kind, scope, [key], "prop", key);
    }
  }

  // The value of an object literal's `name: value` field, or undefined.
  function fieldValue(obj, name) {
    obj = obj === undefined ? undefined : unwrap(obj);
    if (obj === undefined || !ts.isObjectLiteralExpression(obj)) return undefined;
    const p = obj.properties.find((p) => ts.isPropertyAssignment(p) && propertyName(p.name) === name);
    return p?.initializer;
  }

  // A string literal's value; a template's with `{}` for each substitution.
  function stringOf(e) {
    if (e === undefined) return null;
    e = unwrap(e);
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text;
    if (ts.isTemplateExpression(e)) return e.head.text + e.templateSpans.map((s) => `{}${s.literal.text}`).join("");
    return null;
  }

  // client.callTool({ name, arguments }) of @modelcontextprotocol/sdk, and fetch(url,
  // { method, body }) or axios.<method>(url, data) to a route of the repo's own.
  function addStoreWrites(node, callee) {
    const args = node.arguments ?? [];
    const method = ts.isPropertyAccessExpression(callee) ? callee.name.text : null;
    if (method === "callTool" && args.length) {
      const toolArgs = fieldValue(args[0], "arguments");
      const name = fieldValue(args[0], "name");
      // a template names no one tool: dynamic, as a variable is
      const tool = name !== undefined && ts.isTemplateExpression(unwrap(name)) ? null : stringOf(name);
      if (toolArgs !== undefined) addFields(toolArgs, "mcp_tool", tool, "prop", "arguments");
      return;
    }
    const url = stringOf(args[0]);
    if (url === null || !url.includes("/")) return; // no path to name a route by
    if (ts.isIdentifier(callee) && callee.text === "fetch") {
      const verb = (stringOf(fieldValue(args[1], "method")) ?? "GET").toUpperCase();
      const body = fieldValue(args[1], "body");
      if (body === undefined) return;
      const inner = unwrap(body);
      if (ts.isCallExpression(inner) && inner.expression.getText(sf) === "JSON.stringify" && inner.arguments.length) {
        addFields(inner.arguments[0], "http_route", `${verb} ${url}`, "arg", "stringify#0");
      } else addWrite(body, "http_route", `${verb} ${url}`, null, "prop", "body");
    } else if (
      ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) &&
      callee.expression.text === "axios" && ["post", "put", "patch"].includes(method) && args.length >= 2
    ) {
      addFields(args[1], "http_route", `${method.toUpperCase()} ${url}`, "arg", `${method}#1`);
    }
  }

  function addCall(node, stack) {
    const callee = unwrap(node.expression);
    addStoreWrites(node, callee);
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
    if (MODEL_CALLS.has(tokenText)) modelCalls.push({ table, node, off });
    if (ts.isPropertyAccessExpression(callee) && !ts.isNewExpression(node)) {
      const mArgs = node.arguments ?? [];
      if ((tokenText === "tool" || tokenText === "registerTool") && mArgs.length >= 2 && stringOf(mArgs[0]) !== null) {
        const handlerArg = strip(mArgs[mArgs.length - 1]);
        if (!isFunctionLike(handlerArg)) mcpHandlerExprs.push(handlerArg);
      } else if (tokenText === "setRequestHandler" && mArgs.length >= 2) {
        const schemaArg = strip(mArgs[0]);
        const isCallTool =
          (ts.isIdentifier(schemaArg) && schemaArg.text === "CallToolRequestSchema") ||
          (ts.isPropertyAccessExpression(schemaArg) && schemaArg.name.text === "CallToolRequestSchema");
        if (isCallTool) {
          const handlerArg = strip(mArgs[1]);
          if (!isFunctionLike(handlerArg)) mcpHandlerExprs.push(handlerArg);
        }
      }
    }
    callKeys.set(node, key);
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
    if (ts.isInterfaceDeclaration(node)) kinds.add(node);
    if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
      kinds.add(node);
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
  collectObjectFields(sf, off, fnNodes, callKeys, table);
}

// ---------------------------------------------------------------------------
// Agent tools
//
// For rowan2.agents, each call named in MODEL_CALLS with the repo functions its agent
// can run as tools: [line, col, end line, end col, tools], each tool [file, line, col,
// snippet, agent, tool file, tool qualname], the first four where it was registered.
// An agent's tools are the elements of a `tools` field of an object the call, or the
// call that built the agent, takes (the AI SDK's generateText and agent classes,
// LangGraph.js createReactAgent, the OpenAI Agents SDK's Agent, Anthropic's
// toolRunner), and of bindTools' argument. A tool runs the function in its execute,
// func or run field, or LangChain's tool(fn, options) runs fn. A library tool has no
// function in the repo, so it is no row.
// ---------------------------------------------------------------------------

const TOOL_WRAPPERS = new Set(["tool", "betaZodTool", "betaTool", "DynamicStructuredTool", "DynamicTool"]);
const TOOL_FIELDS = ["execute", "func", "run"];
const SAME_AGENT = new Set(["withConfig", "withRetry", "withFallbacks"]); // the same agent's tools
const TOOL_DEPTH = 4;

function strip(e) {
  e = unwrap(e);
  while (ts.isAwaitExpression(e)) e = unwrap(e.expression);
  return e;
}

// The declarations of a name; for `{ x }` shorthand, those of the variable x.
function valueDeclarations(id) {
  const p = id.parent;
  if (!ts.isShorthandPropertyAssignment(p) || p.name !== id) return declarations(id);
  let sym = checker.getShorthandAssignmentValueSymbol(p);
  if (sym !== undefined && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  return sym?.declarations ?? [];
}

// What a name was initialized to, or null.
function initializer(id) {
  for (const d of valueDeclarations(id)) {
    if (ts.isVariableDeclaration(d) && d.initializer !== undefined) return d.initializer;
  }
  return null;
}

// The value of an object literal's `name` field (a method is its own value), or undefined.
function objectField(obj, name) {
  obj = obj === undefined ? undefined : strip(obj);
  if (obj === undefined || !ts.isObjectLiteralExpression(obj)) return undefined;
  for (const p of obj.properties) {
    if (propertyName(p.name) !== name) continue;
    if (ts.isPropertyAssignment(p)) return p.initializer;
    if (ts.isShorthandPropertyAssignment(p)) return p.name;
    if (ts.isMethodDeclaration(p)) return p;
  }
  return undefined;
}

// [registration, tool] pairs of a tools value: an array's elements, an object's values.
function toolList(expr, depth) {
  expr = strip(expr);
  if (depth > TOOL_DEPTH) return [];
  if (ts.isIdentifier(expr)) {
    const init = initializer(expr);
    return init === null ? [] : toolList(init, depth + 1);
  }
  const out = [];
  if (ts.isArrayLiteralExpression(expr)) {
    for (const e of expr.elements) {
      if (ts.isSpreadElement(e)) out.push(...toolList(e.expression, depth + 1));
      else out.push([e, e]);
    }
  } else if (ts.isObjectLiteralExpression(expr)) {
    for (const p of expr.properties) {
      if (ts.isPropertyAssignment(p)) out.push([p, p.initializer]);
      else if (ts.isShorthandPropertyAssignment(p)) out.push([p, p.name]);
      else if (ts.isSpreadAssignment(p)) out.push(...toolList(p.expression, depth + 1));
    }
  }
  return out;
}

// [registration, tool, agent name] for the tools of an agent expression.
function agentTools(expr, depth) {
  expr = strip(expr);
  if (depth > TOOL_DEPTH) return [];
  if (ts.isIdentifier(expr)) {
    const init = initializer(expr);
    return init === null ? [] : agentTools(init, depth + 1).map(([r, t]) => [r, t, expr.text]);
  }
  if (!ts.isCallExpression(expr) && !ts.isNewExpression(expr)) return [];
  const callee = strip(expr.expression);
  const agent = callee.getText().replace(/\s+/g, "");
  const args = expr.arguments ?? [];
  const out = [];
  for (const a of args) {
    const tools = objectField(a, "tools");
    if (tools !== undefined) out.push(...toolList(tools, 0).map(([r, t]) => [r, t, agent]));
  }
  if (ts.isPropertyAccessExpression(callee)) {
    const method = callee.name.text;
    if (method === "bindTools" && args.length) out.push(...toolList(args[0], 0).map(([r, t]) => [r, t, agent]));
    if (method === "bindTools" || SAME_AGENT.has(method)) out.push(...agentTools(callee.expression, depth + 1));
  }
  return out;
}

// The repo functions ({file, qualname}) a tool expression runs.
function toolFunctions(expr, depth) {
  expr = strip(expr);
  if (depth > TOOL_DEPTH) return [];
  if (isFunctionLike(expr)) return declared.has(expr) ? [declared.get(expr)] : [];
  if (ts.isIdentifier(expr)) {
    const out = [];
    for (const d of valueDeclarations(expr)) {
      const fn = functionTarget(d);
      if (fn !== null && declared.has(fn)) out.push(declared.get(fn));
      else if (ts.isVariableDeclaration(d) && d.initializer !== undefined) {
        out.push(...toolFunctions(d.initializer, depth + 1));
      }
    }
    return out;
  }
  if (!ts.isCallExpression(expr) && !ts.isNewExpression(expr)) return [];
  const callee = strip(expr.expression);
  const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : null;
  if (!TOOL_WRAPPERS.has(name)) return [];
  const args = expr.arguments ?? [];
  for (const key of TOOL_FIELDS) {
    const fn = objectField(args[0], key);
    if (fn !== undefined) return toolFunctions(fn, depth + 1);
  }
  return name === "tool" && args.length >= 2 ? toolFunctions(args[0], depth + 1) : [];
}

const offsetsOf = new Map(); // source file -> {rel, off}, or null outside the repo's files
for (const call of modelCalls) {
  const callee = unwrap(call.node.expression);
  const found = agentTools(call.node, 0);
  if (ts.isPropertyAccessExpression(callee)) found.push(...agentTools(callee.expression, 1));
  else if (ts.isIdentifier(callee) && callee.text === "run" && call.node.arguments?.length) {
    found.push(...agentTools(call.node.arguments[0], 1)); // the OpenAI Agents SDK's run(agent, input)
  }
  const tools = [];
  for (const [reg, tool, agent] of found) {
    const sf = reg.getSourceFile();
    if (!offsetsOf.has(sf)) {
      const rel = path.relative(root, sf.fileName).split(path.sep).join("/");
      offsetsOf.set(sf, tableOf.has(rel) ? { rel, off: new Offsets(sf) } : null);
    }
    const at = offsetsOf.get(sf);
    if (at === null) continue;
    const [line, col] = at.off.lineCol(reg.getStart(sf));
    const snippet = reg.getText(sf).replace(/\s+/g, " ");
    for (const fn of toolFunctions(tool, 0)) tools.push([at.rel, line, col, snippet, agent, fn.file, fn.qualname]);
  }
  const sf = call.node.getSourceFile();
  call.table.tools.push([
    ...call.off.lineCol(call.node.getStart(sf)), ...call.off.lineCol(call.node.getEnd()), tools,
  ]);
}

// ---------------------------------------------------------------------------
// Cross-file MCP tool handlers
// ---------------------------------------------------------------------------

function resolveMcpHandler(expr) {
  const direct = toolFunctions(expr, 0);
  if (direct.length) return direct;
  const s = strip(expr);
  if (ts.isPropertyAccessExpression(s)) {
    const out = [];
    for (const d of declarations(s.name)) {
      const t = target(d, s.name.text, false);
      if (t !== null && t.inRepo) out.push(t);
    }
    return out;
  }
  return [];
}

const mcpSeen = new Map(); // table -> Set("start:end")
for (const expr of mcpHandlerExprs) {
  for (const entry of resolveMcpHandler(expr)) {
    const meta = fnMeta.get(`${entry.file}\0${entry.qualname}`);
    if (meta === undefined) continue;
    const { node: fn, sf, off, table } = meta;
    const firstParam = fn.parameters.find((p) => !(ts.isIdentifier(p.name) && p.name.text === "this"));
    if (firstParam === undefined) continue;
    if (!mcpSeen.has(table)) mcpSeen.set(table, new Set());
    const seen = mcpSeen.get(table);
    const pushSpan = (s, e) => {
      const k = `${s}:${e}`;
      if (!seen.has(k)) {
        seen.add(k);
        table.mcp_sources.push([s, e]);
      }
    };
    pushSpan(off.byte(firstParam.getStart(sf)), off.byte(firstParam.getEnd()));
    pushSpan(off.byte(firstParam.name.getStart(sf)), off.byte(firstParam.name.getEnd()));
    if (ts.isObjectBindingPattern(firstParam.name)) {
      for (const el of firstParam.name.elements) {
        if (ts.isIdentifier(el.name)) {
          pushSpan(off.byte(el.name.getStart(sf)), off.byte(el.name.getEnd()));
        }
      }
    }
  }
}
for (const table of files) {
  table.mcp_sources.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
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
  const sf = fn.getSourceFile();
  // An overload signature or an abstract method, unless it is a package's declaration
  // (a .d.ts in node_modules): the call lands in that package, which rowan2.deps asks.
  const packaged = sf.isDeclarationFile && sf.fileName.split("/").includes("node_modules");
  if (fn.body === undefined && !packaged) return null;
  const known = declared.get(fn);
  if (known !== undefined) return { ...known, inRepo: true };
  const [line] = new Offsets(sf).lineCol(fn.getStart(sf));
  const qual = functionName(fn) ?? name;
  return { file: null, qualname: `${libraryModule(sf.fileName)}.${qual}`, line, inRepo: false };
}

function declarations(token) {
  let sym = checker.getSymbolAtLocation(token);
  if (sym !== undefined && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  return sym !== undefined && sym.declarations !== undefined ? sym.declarations : [];
}

function resolve(site) {
  const node = site.node;
  const name = site.token.text;
  const decls = declarations(site.token);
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

// ---------------------------------------------------------------------------
// Subclass overrides
//
// The checker answers a method call with the member of the receiver's declared type.
// When that is a class, the object at run time may be a subclass whose own method runs
// instead; when it is an interface or an abstract method, the answer has no body at all
// and the call used to stay unresolved. So a call `x.m()` that lands on a member m of a
// repo class or interface C also gets an edge to each method m declared, with a body,
// in a repo class that extends or implements C at any depth, how="override": an
// assumption, as in rowan2.resolve_py. The class tree comes from the checker (each
// heritage clause's type), not from names. When the receiver's own type is a repo class
// below C (as `this` is inside a subclass), only what is below that class counts.
// `super.m()`, `new C()` and static methods are never dispatched. Every override gets its
// edge; rowan2.crossfile bounds a call with many.
// Not followed: a class that inherits m from a base outside C's tree.
// ---------------------------------------------------------------------------

const below = new Map(); // class or interface -> the repo classes and interfaces under it
const above = new Map(); // class or interface -> the repo ones it extends or implements
for (const node of kinds) {
  for (const clause of node.heritageClauses ?? []) {
    for (const t of clause.types) {
      const sym = checker.getTypeAtLocation(t).getSymbol();
      for (const d of sym?.declarations ?? []) {
        if (!kinds.has(d) || d === node) continue;
        if (!below.has(d)) below.set(d, []);
        below.get(d).push(node);
        if (!above.has(node)) above.set(node, []);
        above.get(node).push(d);
      }
    }
  }
}

function closure(start, links) {
  const out = [];
  const seen = new Set([start]);
  const todo = [start];
  while (todo.length) {
    for (const next of links.get(todo.pop()) ?? []) {
      if (!seen.has(next)) {
        seen.add(next);
        out.push(next);
        todo.push(next);
      }
    }
  }
  return out;
}

const MEMBERS = [
  ts.SyntaxKind.MethodDeclaration, ts.SyntaxKind.MethodSignature,
  ts.SyntaxKind.PropertyDeclaration, ts.SyntaxKind.PropertySignature,
];

function isStatic(member) {
  return (ts.getCombinedModifierFlags(member) & ts.ModifierFlags.Static) !== 0;
}

// The override targets of one call, beside the targets it already has.
function overrides(site, targets) {
  const callee = unwrap(site.node.expression);
  if (site.ctor || !ts.isPropertyAccessExpression(callee)) return [];
  if (callee.expression.kind === ts.SyntaxKind.SuperKeyword) return [];
  const name = site.token.text;
  const have = new Set(targets.map((t) => `${t.file}:${t.qualname}`));
  const out = [];
  for (const d of declarations(site.token)) {
    if (!MEMBERS.includes(d.kind) || !kinds.has(d.parent) || isStatic(d)) continue;
    let root = d.parent;
    const own = checker.getTypeAtLocation(callee.expression).getSymbol();
    for (const r of own?.declarations ?? []) {
      if (kinds.has(r) && closure(r, above).includes(root)) root = r;
    }
    for (const sub of closure(root, below)) {
      for (const m of sub.members) {
        if (propertyName(m.name) !== name || isStatic(m)) continue;
        const t = target(m, name, false);
        if (t === null || !t.inRepo || have.has(`${t.file}:${t.qualname}`)) continue;
        have.add(`${t.file}:${t.qualname}`);
        out.push(t);
      }
    }
  }
  return out;
}

const edges = [];
for (const site of sites) {
  const at = [site.caller, site.rel, site.line, site.col];
  const [targets, how] = site.token === null ? [[], "unresolved"] : resolve(site);
  const more = site.token === null || how === "name-match" ? [] : overrides(site, targets);
  for (const t of targets) edges.push([...at, t.qualname, t.file, t.line, how]);
  for (const t of more) edges.push([...at, t.qualname, t.file, t.line, "override"]);
  if (targets.length === 0 && !more.length) edges.push([...at, null, null, null, "unresolved"]);
}
edges.sort((a, b) =>
  a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : a[2] - b[2] || a[3] - b[3] ||
  ((a[4] ?? "") < (b[4] ?? "") ? -1 : (a[4] ?? "") > (b[4] ?? "") ? 1 : 0) ||
  (a[7] < b[7] ? -1 : a[7] > b[7] ? 1 : 0)
);

process.stdout.write(JSON.stringify({
  version: ts.version, files, edges, touched: [...touched].sort(), listed: [...listed].sort(),
}));
