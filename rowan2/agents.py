"""The agent trust boundary: who controls a model's prompt, joined to what the model
can do.

The taint rules of the py-agent-trust-boundary class report every flow from an
untrusted source into the prompt or messages argument of a model call. On its own
such a flow proves nothing: a model that can only answer is not a sink. `link` keeps
a prompt flow only when the second half can be shown too, and extends the flow with
it, so a finding of this class reads source -> prompt -> model call -> privileged
action. There are two kinds of second half:

* Registration. The model call's agent was built with tools (LangChain and
  LangGraph `tools=[...]`, `bind_tools`, `ToolNode`; CrewAI, smolagents, OpenAI
  Agents and Google ADK `Agent(tools=...)`; pydantic-ai `@agent.tool`), and one of
  those tools is a repo function whose parameter reaches a sink of another class.
  The privilege is computed by the cross-file layer (`crossfile.privileged`) from
  the tool's own body and the calls it makes, never from the tool's name, so a
  library tool with no body in the repo (LangChain's ShellTool) does not count.
* Reply. The same model call's result reaches a sink of another class: the
  llm_output finding another class already reports, starting at this very call.
  That covers raw SDK tool-calling loops, where the dispatch from the model's
  tool_calls to a function is ordinary dataflow.

The ts-agent-trust-boundary class is joined the same way, from what the TypeScript
resolver records: the tools table of rowan2/ts/extract.js names, for each model call,
the repo functions its agent registers as tools, and the cross-file layer walks them
on the TypeScript edges.

Every finding carries the "model-follows-injection" assumption, because whether
the model obeys the injected text is the one hop static analysis cannot prove, and
its base severity is that of the privileged action when that is lower.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from rowan2 import crossfile, opengrep
from rowan2.resolve_py import CallEdge
from rowan2.rules import RuleSet
from rowan2.schema import Assumption, Finding, FlowStep, Severity, StepKind
from rowan2.stores import _FUNCS, _dotted, _Module, _Repo

CLASS_ID = "py-agent-trust-boundary"
PREFIX = CLASS_ID + "."
TS_CLASS_ID = "ts-agent-trust-boundary"
TS_PREFIX = TS_CLASS_ID + "."

# Builders that take an agent's tools: callee name -> (keyword, positional index).
_BUILDERS = {
    "create_react_agent": ("tools", 1),
    "create_agent": ("tools", 1),
    "create_tool_calling_agent": ("tools", 1),
    "create_openai_tools_agent": ("tools", 1),
    "create_openai_functions_agent": ("tools", 1),
    "create_structured_chat_agent": ("tools", 1),
    "create_json_chat_agent": ("tools", 1),
    "create_xml_agent": ("tools", 1),
    "initialize_agent": ("tools", 0),
    "AgentExecutor": ("tools", None),
    "Agent": ("tools", None),  # CrewAI, OpenAI Agents, pydantic-ai, Google ADK
    "LlmAgent": ("tools", None),
    "CodeAgent": ("tools", 0),  # smolagents
    "ToolCallingAgent": ("tools", 0),
    "ToolNode": ("tools", 0),
    "bind_tools": ("tools", 0),
}
# Calls that return the same agent with a setting changed.
_SAME_AGENT = {"with_config", "with_retry", "with_fallbacks", "with_listeners", "with_types"}
# Wrappers that turn a function into a tool, and the argument that names it.
_WRAPPERS = {"tool", "Tool", "StructuredTool", "FunctionTool", "function_tool", "from_function"}
# The methods of a tool class that receive the model's arguments.
_TOOL_METHODS = ("_run", "_arun", "forward", "run")
# Callees of the class spec's prompt sinks: the call a sink argument belongs to.
_ENTRY = {
    "invoke",
    "ainvoke",
    "stream",
    "astream",
    "create",
    "parse",
    "run",
    "run_sync",
    "run_stream",
    "run_streamed",
    "run_async",
    "arun",
    "kickoff",
    "kickoff_async",
    "kickoff_for_each",
    "Task",
    "query",
    # Raw SDK clients (litellm, ollama, Google GenAI, Bedrock, Cohere). These names
    # are common, but a call only counts here when a prompt sink matched inside it,
    # and those sinks require the client's own import or constructor.
    "completion",
    "acompletion",
    "chat",
    "chat_stream",
    "generate",
    "generate_content",
    "generate_content_stream",
    "converse",
    "post",
    "converse_stream",
    "invoke_model",
    "invoke_model_with_response_stream",
}
_MAX_DEPTH = 4


@dataclass(frozen=True)
class _Registration:
    """A tool registered for an agent: where, and the repo function it is."""

    file: str
    line: int
    column: int
    snippet: str
    agent: str
    tool_file: str
    tool_qualname: str
    guardrail: str  # the guardrail keywords on the tool or its agent, "" for none


def _guardrails(*calls: ast.AST) -> str:
    """The guardrail keywords (input_guardrails, tool_input_guardrails...) on these
    calls. A guardrail checks the model's input or the tool's arguments at run time,
    which the walk cannot see, so a finding through one says so in an assumption."""
    names = set()
    for call in calls:
        if isinstance(call, ast.Call):
            names.update(kw.arg for kw in call.keywords if kw.arg and "guardrail" in kw.arg)
    return ", ".join(sorted(names))


def _tail(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _argument(call: ast.Call, keyword: str, index: int | None) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == keyword:
            return kw.value
    if index is not None and index < len(call.args):
        arg = call.args[index]
        return None if isinstance(arg, ast.Starred) else arg
    return None


@dataclass
class _Tables:
    """What one module says about agents, built on first use."""

    calls: list[tuple[int, int, ast.Call]]  # (start, end, node), every call
    funcs: list[tuple[int, int, str]]  # (start, end, qualname), every def
    defs: dict[str, list[tuple[str, ast.AST]]]  # name -> [(qualname, def)], innermost last
    assigns: dict[str, list[tuple[str | None, ast.expr]]]  # dotted target -> [(scope, value)]
    decorated: dict[str, list[tuple[ast.AST, ast.expr]]]  # agent -> [(def, decorator)]
    nodes: dict[str, list[ast.expr]]  # graph -> node expressions passed to add_node


class _Index:
    def __init__(self, root: Path, files: list[str]):
        self.root = root
        self.repo = _Repo(root, files)
        self.by_rel = {m.rel: m for m in self.repo.mods.values()}
        self.lines: dict[str, list[bytes]] = {}
        self._tables: dict[str, _Tables] = {}

    def module(self, rel: str) -> _Module | None:
        return self.by_rel.get(rel)

    def _lines(self, mod: _Module) -> list[bytes]:
        """The module's lines, split where ast and mod.starts split them."""
        if mod.rel not in self.lines:
            data = opengrep.read_source(self.root / mod.rel, self.root) or b""
            self.lines[mod.rel] = re.split(rb"\r\n|\r|\n", data)
        return self.lines[mod.rel]

    def offset(self, mod: _Module, line: int, column: int) -> int:
        """The byte offset of a 1-based line and character column."""
        text = self._lines(mod)[line - 1].decode("utf-8", errors="replace")
        return mod.starts[line - 1] + len(text[: column - 1].encode("utf-8"))

    def column(self, mod: _Module, node: ast.AST) -> int:
        """The 1-based character column of a node, as Opengrep reports columns."""
        raw = self._lines(mod)[node.lineno - 1][: node.col_offset]
        return len(raw.decode("utf-8", errors="replace")) + 1

    def step(self, mod: _Module, node: ast.AST, kind: StepKind, note: str) -> FlowStep:
        return FlowStep(
            file=mod.rel,
            line=node.lineno,
            column=self.column(mod, node),
            snippet=" ".join(ast.unparse(node).split()),
            kind=kind,
            note=note,
        )

    def tables(self, mod: _Module) -> _Tables:
        if mod.rel in self._tables:
            return self._tables[mod.rel]
        t = _Tables([], [], {}, {}, {}, {})
        self._tables[mod.rel] = t

        def visit(node: ast.AST, stack: list[str], scope: str | None) -> None:
            if isinstance(node, (*_FUNCS, ast.ClassDef)):
                qualname = ".".join([mod.name, *stack, node.name])
                t.defs.setdefault(node.name, []).append((qualname, node))
                if isinstance(node, _FUNCS):
                    t.funcs.append((*mod.span(node), qualname))
                    for dec in node.decorator_list:
                        callee = dec.func if isinstance(dec, ast.Call) else dec
                        if isinstance(callee, ast.Attribute) and callee.attr in (
                            "tool",
                            "tool_plain",
                        ):
                            agent = _dotted(callee.value)
                            if agent:
                                t.decorated.setdefault(agent, []).append((node, dec))
                for child in ast.iter_child_nodes(node):
                    visit(
                        child, [*stack, node.name], qualname if isinstance(node, _FUNCS) else scope
                    )
                return
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    dotted = _dotted(target)
                    if dotted:
                        t.assigns.setdefault(dotted, []).append((scope, node.value))
            if isinstance(node, ast.Call):
                t.calls.append((*mod.span(node), node))
                if _tail(node) == "add_node" and isinstance(node.func, ast.Attribute):
                    graph = _dotted(node.func.value)
                    action = _argument(node, "action", 1 if len(node.args) > 1 else 0)
                    if graph and action is not None:
                        t.nodes.setdefault(graph, []).append(action)
            for child in ast.iter_child_nodes(node):
                visit(child, stack, scope)

        visit(mod.tree, [], None)
        return t

    # -- the model call a prompt sink belongs to ---------------------------------

    def entry_call(self, mod: _Module, step: FlowStep) -> ast.Call | None:
        """The innermost model or agent call around a prompt sink."""
        at = self.offset(mod, step.line, step.column)
        around = [
            (end - start, node)
            for start, end, node in self.tables(mod).calls
            if start < at < end and _tail(node) in _ENTRY
        ]
        if not around:
            around = [
                (end - start, node)
                for start, end, node in self.tables(mod).calls
                if start <= at < end and _tail(node) in _ENTRY
            ]
        return min(around, key=lambda x: x[0])[1] if around else None

    def scope(self, mod: _Module, node: ast.AST) -> str | None:
        start = mod.span(node)[0]
        inside = [(e - s, q) for s, e, q in self.tables(mod).funcs if s <= start < e]
        return min(inside)[1] if inside else None

    # -- the agent's tools --------------------------------------------------------

    def registrations(self, mod: _Module, call: ast.Call) -> list[_Registration]:
        """The repo tool functions the agent of a model call can call."""
        if _tail(call) == "Task":
            agent = _argument(call, "agent", None)
        elif (
            _tail(call) in ("run", "run_sync", "run_streamed")
            and isinstance(call.func, ast.Attribute)
            and _dotted(call.func.value) in ("Runner", "agents.Runner")
        ):
            agent = _argument(call, "starting_agent", 0)
        elif isinstance(call.func, ast.Attribute):
            agent = call.func.value
        else:
            return []
        out: list[_Registration] = []
        scope = self.scope(mod, call)
        for mod2, at, tool, name, guard in self._agent_tools(mod, agent, scope, 0, set()):
            for tool_file, qualname, tool_guard in self._tool_functions(mod2, tool, 0):
                step = self.step(mod2, at, StepKind.propagate, "")
                guardrail = ", ".join(g for g in (guard, tool_guard) if g)
                out.append(
                    _Registration(
                        step.file,
                        step.line,
                        step.column,
                        step.snippet,
                        name,
                        tool_file,
                        qualname,
                        guardrail,
                    )
                )
        return sorted(set(out), key=lambda r: (r.file, r.line, r.column, r.tool_qualname))

    def _values(self, mod: _Module, dotted: str, scope: str | None) -> list[ast.expr]:
        """What a name was assigned: in this scope, else at module level. An attribute
        of self is set in one method and used in another, so any scope counts for it."""
        options = self.tables(mod).assigns.get(dotted, [])
        for want in (scope, None):
            found = [value for s, value in options if s == want]
            if found:
                return found
        return [options[0][1]] if options and dotted.startswith("self.") else []

    def _value(self, mod: _Module, dotted: str, scope: str | None) -> ast.expr | None:
        values = self._values(mod, dotted, scope)
        return values[0] if values else None

    def _agent_tools(self, mod, expr, scope, depth, seen) -> list[tuple]:
        """(module, registration node, tool node, agent name, guardrails) for the tools
        an agent expression has. A decorator registers the function it decorates."""
        if expr is None or depth > _MAX_DEPTH:
            return []
        out: list[tuple] = []
        if isinstance(expr, (ast.Name, ast.Attribute)):
            dotted = _dotted(expr)
            if dotted is None or (mod.rel, scope, dotted) in seen:
                return []
            seen.add((mod.rel, scope, dotted))
            for fn, dec in self.tables(mod).decorated.get(dotted, []):
                out.append((mod, dec, fn, dotted, ""))
            if scope is None:
                target = self.repo.canonical(f"{mod.name}.{dotted}")
                for mod2 in self.repo.mods.values():
                    if mod2 is mod:
                        continue
                    for alias, entries in self.tables(mod2).decorated.items():
                        head, _, rest = alias.partition(".")
                        q = mod2.imports.get(head)
                        q = f"{q}.{rest}" if q and rest else q
                        if q and self.repo.canonical(q) == target:
                            for fn, dec in entries:
                                out.append((mod2, dec, fn, dotted, ""))
            values = self._values(mod, dotted, scope)
            if values:
                for value in values:
                    out += self._agent_tools(mod, value, scope, depth + 1, seen)
            else:  # an agent imported from another repo module
                qualified = self.repo.qualify(mod, expr) or ""
                modname, _, name = qualified.rpartition(".")
                mod2 = self.repo.module(modname) if modname else None
                if mod2 is not None and mod2 is not mod:
                    out += self._agent_tools(mod2, ast.Name(id=name), None, depth + 1, seen)
            return [(m, a, t, dotted, g) for m, a, t, _, g in out]
        if not isinstance(expr, ast.Call):
            return []
        tail = _tail(expr)
        name = _dotted(expr.func) or tail or ""
        if tail in _BUILDERS:
            keyword, index = _BUILDERS[tail]
            tools = self._tools(mod, _argument(expr, keyword, index), scope, 0)
            out += [(mod, e, e, name, _guardrails(expr)) for e in tools]
            if tail == "bind_tools" and isinstance(expr.func, ast.Attribute):
                out += self._agent_tools(mod, expr.func.value, scope, depth + 1, seen)
        elif tail == "Crew":
            for agent in self._tools(mod, _argument(expr, "agents", None), scope, 0):
                out += self._agent_tools(mod, agent, scope, depth + 1, seen)
        elif tail in ("Runner", "InMemoryRunner"):  # Google ADK: the runner's agent
            out += self._agent_tools(mod, _argument(expr, "agent", 0), scope, depth + 1, seen)
        elif tail == "compile" and isinstance(expr.func, ast.Attribute):
            graph = _dotted(expr.func.value)
            for node in self.tables(mod).nodes.get(graph or "", []):
                if isinstance(node, ast.Name):
                    node = self._value(mod, node.id, scope) or node
                if isinstance(node, ast.Call) and _tail(node) == "ToolNode":
                    tools = self._tools(mod, _argument(node, "tools", 0), scope, 0)
                    out += [(mod, e, e, graph or name, "") for e in tools]
        elif tail in _SAME_AGENT and isinstance(expr.func, ast.Attribute):
            out += self._agent_tools(mod, expr.func.value, scope, depth + 1, seen)
        else:
            found = self.repo.definition(self.repo.qualify(mod, expr.func))
            if found and isinstance(found[1], _FUNCS):
                out += self._returned(found[0], found[1], depth + 1, seen)
        return out

    def _returned(self, mod, fn, depth, seen) -> list[tuple]:
        """The tools of the agents a repo function returns."""
        qualname = next(
            (q for q, node in self.tables(mod).defs.get(fn.name, []) if node is fn), None
        )
        out = []
        for node in ast.walk(fn):
            if isinstance(node, ast.Return) and node.value is not None:
                out += self._agent_tools(mod, node.value, qualname, depth, seen)
        return out

    def _tools(self, mod, expr, scope, depth) -> list[ast.expr]:
        """The elements of a tools argument: a list, or a name assigned one."""
        if expr is None or depth > _MAX_DEPTH:
            return []
        if isinstance(expr, (ast.List, ast.Tuple)):
            out = []
            for e in expr.elts:
                if isinstance(e, ast.Starred):
                    out += self._tools(mod, e.value, scope, depth + 1)
                else:
                    out.append(e)
            return out
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = self._tools(mod, expr.left, scope, depth + 1)
            return left + self._tools(mod, expr.right, scope, depth + 1)
        if isinstance(expr, (ast.Name, ast.Attribute)):
            value = self._value(mod, _dotted(expr) or "", scope)
            return self._tools(mod, value, scope, depth + 1)
        return []

    def _tool_functions(self, mod, expr, depth) -> list[tuple[str, str, str]]:
        """(file, qualname, guardrails) of the repo functions a tool expression runs."""
        if depth > _MAX_DEPTH:
            return []
        if isinstance(expr, _FUNCS):  # registered by a decorator
            defs = self.tables(mod).defs.get(expr.name, [])
            return [
                (mod.rel, q, _guardrails(*expr.decorator_list)) for q, node in defs if node is expr
            ]
        if isinstance(expr, (ast.Name, ast.Attribute)):
            # A module-level def, then an import, then a nested def, then an assignment.
            dotted = _dotted(expr) or ""
            top = mod.defs.get(dotted) if "." not in dotted else None
            if top is not None:
                return self._def_functions(mod, f"{mod.name}.{dotted}", top)
            found = self.repo.definition(self.repo.qualify(mod, expr))
            if found:
                mod2, node = found
                return self._def_functions(mod2, f"{mod2.name}.{node.name}", node)
            nested = self.tables(mod).defs.get(dotted, []) if "." not in dotted else []
            if nested:
                return self._def_functions(mod, *nested[0])
            value = self._value(mod, dotted, None)
            return self._tool_functions(mod, value, depth + 1) if value is not None else []
        if isinstance(expr, ast.Call):
            tail = _tail(expr)
            if tail in _WRAPPERS:
                fn = _argument(expr, "func", 0) or _argument(expr, "coroutine", None)
                return self._tool_functions(mod, fn, depth + 1) if fn is not None else []
            return self._tool_functions(mod, expr.func, depth + 1)
        return []

    def _def_functions(self, mod, qualname, node) -> list[tuple[str, str, str]]:
        if isinstance(node, _FUNCS):
            return [(mod.rel, qualname, _guardrails(*node.decorator_list))]
        if isinstance(node, ast.ClassDef):
            return [
                (mod.rel, f"{qualname}.{m.name}", "")
                for m in node.body
                if isinstance(m, _FUNCS) and m.name in _TOOL_METHODS
            ]
        return []


# ---------------------------------------------------------------------------
# Joining the halves
# ---------------------------------------------------------------------------


def _unique(assumptions: list[Assumption]) -> list[Assumption]:
    """Each assumption once: the two halves may share a call."""
    out: list[Assumption] = []
    for a in assumptions:
        if a not in out:
            out.append(a)
    return out


def _same(a: FlowStep, b: FlowStep) -> bool:
    return (a.file, a.line, a.column, a.snippet) == (b.file, b.line, b.column, b.snippet)


def _join(prompt: list[FlowStep], rest: list[FlowStep]) -> list[FlowStep]:
    """The prompt flow, then the rest: one sink, adjacent repeats dropped."""
    steps = [*prompt[:-1], prompt[-1].model_copy(update={"kind": StepKind.propagate})]
    for s in rest:
        if not _same(steps[-1], s):
            steps.append(s.model_copy(update={"kind": StepKind.propagate}))
    steps[-1] = steps[-1].model_copy(update={"kind": StepKind.sink})
    return steps


def _ts_entry(tables: dict[str, dict], step: FlowStep) -> list | None:
    """The tools row of the innermost model or agent call around a TypeScript prompt
    sink. Its columns are 0-based, Opengrep's 1-based."""
    rows = tables.get(step.file, {}).get("tools", [])
    if step.column is None:
        return None
    around = [r for r in rows if (r[0], r[1] + 1) <= (step.line, step.column) < (r[2], r[3] + 1)]
    return max(around, key=lambda r: (r[0], r[1])) if around else None


_PROMPT_NOTE = "into the prompt of a model call; the model may follow injected instructions"


def link(
    root: Path,
    ruleset: RuleSet,
    findings: list[Finding],
    files: list[str],
    edges: list[CallEdge],
    opaque: set[str],
    timeout: int,
    ts: tuple[list[CallEdge], set[str], dict[str, dict]] | None = None,
) -> tuple[list[Finding], int]:
    """The findings with the raw prompt flows replaced by the trust-boundary findings
    they are the first half of, and the resource bounds the tools' privilege walk hit.
    `files` are the Python files scanned; `edges`, `opaque` and `timeout` go to the
    cross-file layer for that walk. `ts` is the TypeScript resolver's (edges, opaque
    calls, tables); without it the TypeScript prompt flows are dropped."""
    raw = [f for f in findings if f.rule.startswith((PREFIX, TS_PREFIX))]
    kept = [f for f in findings if not f.rule.startswith((PREFIX, TS_PREFIX))]
    if not raw:
        return kept, 0
    by_id = {c.id: c for c in ruleset.classes}

    def others(cls_id: str) -> list:
        lang = by_id[cls_id].language
        return [c for c in ruleset.classes if c.language == lang and c.id != cls_id]

    replies: dict[tuple[str, int, int | None], list[Finding]] = {}
    for g in kept:
        if g.rule.endswith(".llm_output"):
            first = g.flow[0]
            replies.setdefault((first.file, first.line, first.column), []).append(g)

    halves = []  # (prompt finding, (file, line, column) of the model call, registrations)
    py = [f for f in raw if f.rule.startswith(PREFIX)]
    if py:
        index = _Index(Path(root), files)
        for f in py:
            mod = index.module(f.sink.file)
            call = index.entry_call(mod, f.sink) if mod else None
            if call is not None:
                at = (mod.rel, call.lineno, index.column(mod, call))
                halves.append((f, at, index.registrations(mod, call)))
    ts_edges, ts_opaque, tables = ts or ([], set(), {})
    for f in raw:
        row = _ts_entry(tables, f.sink) if f.rule.startswith(TS_PREFIX) else None
        if row is not None:
            regs = {_Registration(t[0], t[1], t[2] + 1, *t[3:], "") for t in row[4]}
            regs = sorted(regs, key=lambda r: (r.file, r.line, r.column, r.tool_qualname))
            halves.append((f, (f.sink.file, row[0], row[1] + 1), regs))

    py_funcs, ts_funcs = set(), set()
    for f, _, regs in halves:
        funcs = ts_funcs if f.rule.startswith(TS_PREFIX) else py_funcs
        funcs.update((r.tool_file, r.tool_qualname) for r in regs)
    privileged, bounds = {}, 0
    if py_funcs:
        privileged, bounds = crossfile.privileged(
            root, ruleset, edges, opaque, timeout, py_funcs, others(CLASS_ID)
        )
    if ts_funcs:
        found, n = crossfile.privileged(
            root,
            ruleset,
            ts_edges,
            ts_opaque,
            timeout,
            ts_funcs,
            others(TS_CLASS_ID),
            "typescript",
            tables,
        )
        privileged, bounds = {**privileged, **found}, bounds + n

    out: dict[str, Finding] = {}
    for f, key, regs in halves:
        cls = by_id[TS_CLASS_ID if f.rule.startswith(TS_PREFIX) else CLASS_ID]
        prompt = [*f.flow[:-1], f.sink.model_copy(update={"note": _PROMPT_NOTE})]
        assumption = Assumption(
            kind="model-follows-injection",
            file=key[0],
            line=key[1],
            detail="the model is assumed to follow instructions injected into its prompt",
        )
        joined = []
        for r in regs:
            if (r.tool_file, r.tool_qualname) not in privileged:
                continue
            tool_cls, steps, assumptions = privileged[(r.tool_file, r.tool_qualname)]
            registered = FlowStep(
                file=r.file,
                line=r.line,
                column=r.column,
                snippet=r.snippet,
                kind=StepKind.propagate,
                note=f"registered as a tool of {r.agent}",
            )
            first = steps[0].model_copy(update={"note": "tool argument chosen by the model"})
            if r.guardrail:
                assumptions = [
                    *assumptions,
                    Assumption(
                        kind="guardrail-not-checked",
                        file=r.file,
                        line=r.line,
                        detail=f"{r.guardrail} guards this tool at run time; not analyzed",
                    ),
                ]
            joined.append((tool_cls.base_severity, [registered, first, *steps[1:]], assumptions))
        for g in replies.get(key, []):
            first = g.flow[0].model_copy(update={"note": "the model's reply"})
            joined.append((g.base_severity, [first, *g.flow[1:]], g.assumptions))
        for base, rest, assumptions in joined:
            finding = Finding(
                rule=f.rule,
                cwe=cls.cwe,
                base_severity=min(cls.base_severity, Severity(base)),
                evidence_tier=f.evidence_tier,
                source_kind=f.source_kind,
                flow=_join(prompt, rest),
                assumptions=_unique([*f.assumptions, *assumptions, assumption]),
                sanitizers_seen=f.sanitizers_seen,
                message=" ".join(cls.message.split()),
            )
            out.setdefault(finding.model_dump_json(), finding)
    return [*kept, *out.values()], bounds
