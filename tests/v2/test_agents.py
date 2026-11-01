"""Tests for the agent trust boundary (rowan2.agents): tool registrations read from
the AST, the joining of a prompt flow to what the model can do, and the store-sourced
case under fixtures/agent/ scanned end to end through rowan2.scan."""

import re
from pathlib import Path

import pytest

from rowan2 import agents, crossfile, opengrep
from rowan2.resolve_py import LangserverError, find_langserver
from rowan2.resolve_ts import ResolverError, find_node
from rowan2.rules import load_rules
from rowan2.scan import scan
from rowan2.schema import Finding, FlowStep, Severity, SourceKind, StepKind

FIXTURES = Path(__file__).parent / "fixtures" / "agent"
EXPECT = re.compile(r"#\s*expect:\s*(\w+)")


def _have_langserver() -> bool:
    try:
        find_langserver()
    except LangserverError:
        return False
    return True


needs_engines = pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_langserver(),
    reason="needs Opengrep and a basedpyright-langserver (set ROWAN2_PYRIGHT)",
)


def _write(root: Path, files: dict[str, str]) -> agents._Index:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return agents._Index(root, sorted(files))


def _tools(index: agents._Index, rel: str, line: int) -> set[tuple[str, str, str]]:
    """(agent, tool file, tool qualname) registered for the model call on a line."""
    mod = index.module(rel)
    tables = index.tables(mod)
    calls = [node for _, _, node in tables.calls if node.lineno == line]
    call = max(calls, key=lambda c: mod.span(c)[1] - mod.span(c)[0])
    return {(r.agent, r.tool_file, r.tool_qualname) for r in index.registrations(mod, call)}


# ── Registrations ───────────────────────────────────────────────────────


def test_langchain_tools_list_and_wrappers(tmp_path):
    index = _write(
        tmp_path,
        {
            "tools.py": (
                "import os\n"
                "from langchain_core.tools import BaseTool, StructuredTool, tool\n\n"
                "@tool\n"
                "def run_shell(command: str) -> str:\n"
                "    return os.popen(command).read()\n\n"
                "def plain(text: str) -> str:\n"
                "    return text\n\n"
                "class Disk(BaseTool):\n"
                "    name = 'disk'\n"
                "    def _run(self, path: str) -> str:\n"
                "        return path\n"
            ),
            "app.py": (
                "from langchain_community.tools import ShellTool\n"
                "from langgraph.prebuilt import create_react_agent\n"
                "from tools import Disk, plain, run_shell\n\n"
                "extra = [StructuredTool.from_function(func=plain), Disk()]\n"
                "agent = create_react_agent(model, tools=[run_shell, ShellTool(), *extra])\n\n"
                "def ask(q):\n"
                "    return agent.invoke({'messages': [('user', q)]})\n"
            ),
        },
    )
    assert _tools(index, "app.py", 9) == {
        ("agent", "tools.py", "tools.run_shell"),
        ("agent", "tools.py", "tools.plain"),
        ("agent", "tools.py", "tools.Disk._run"),
    }  # ShellTool has no body in the repo, so it is not resolved


def test_bind_tools_and_compiled_graph_tool_node(tmp_path):
    index = _write(
        tmp_path,
        {
            "app.py": (
                "from langgraph.graph import StateGraph\n"
                "from langgraph.prebuilt import ToolNode\n\n"
                "def run_python(code: str):\n"
                "    exec(code)\n\n"
                "def fetch(url: str):\n"
                "    return url\n\n"
                "llm = ChatOpenAI().bind_tools([run_python])\n"
                "tool_node = ToolNode([fetch])\n"
                "builder = StateGraph(dict)\n"
                "builder.add_node('tools', tool_node)\n"
                "graph = builder.compile()\n\n"
                "def answer(state):\n"
                "    return llm.invoke(state['messages'])\n\n"
                "def run(q):\n"
                "    return graph.invoke({'messages': [q]})\n"
            )
        },
    )
    assert _tools(index, "app.py", 17) == {("llm", "app.py", "app.run_python")}
    assert _tools(index, "app.py", 20) == {("graph", "app.py", "app.fetch")}


def test_reassigned_bind_tools_and_helper_with_same_agent_var_name(tmp_path):
    index = _write(
        tmp_path,
        {
            "app.py": (
                "from agents import Agent, Runner\n\n"
                "def run_cmd(cmd: str):\n"
                "    return cmd\n\n"
                "def make_agent():\n"
                "    agent = Agent(name='ops', tools=[run_cmd])\n"
                "    return agent\n\n"
                "def ask_reassigned(q):\n"
                "    llm = ChatOpenAI()\n"
                "    llm = llm.bind_tools([run_cmd])\n"
                "    return llm.invoke(q)\n\n"
                "def ask_helper(q):\n"
                "    agent = make_agent()\n"
                "    return Runner.run_sync(agent, q)\n"
            )
        },
    )
    assert _tools(index, "app.py", 13) == {("llm", "app.py", "app.run_cmd")}
    assert _tools(index, "app.py", 17) == {("agent", "app.py", "app.run_cmd")}


def test_decorated_tool_of_an_agent_imported_from_another_module(tmp_path):
    index = _write(
        tmp_path,
        {
            "assistant.py": (
                "from pydantic_ai import Agent\n\n"
                "agent = Agent('openai:gpt-4o')\n\n"
                "@agent.tool_plain\n"
                "def run_python(code: str) -> str:\n"
                "    exec(code)\n"
            ),
            "app.py": (
                "from assistant import agent\n\ndef ask(q):\n    return agent.run_sync(q)\n"
            ),
        },
    )
    assert _tools(index, "app.py", 4) == {("agent", "assistant.py", "assistant.run_python")}


def test_crew_agents_and_task_agent(tmp_path):
    index = _write(
        tmp_path,
        {
            "app.py": (
                "from crewai import Agent, Crew, Task\n\n"
                "def run_shell(command: str):\n"
                "    return command\n\n"
                "def summarize(text: str):\n"
                "    return text\n\n"
                "ops = Agent(role='ops', tools=[run_shell])\n"
                "writer = Agent(role='writer', tools=[summarize])\n"
                "crew = Crew(agents=[ops, writer], tasks=[])\n\n"
                "def go(q):\n"
                "    task = Task(description=q, agent=ops)\n"
                "    return crew.kickoff(inputs={'q': q})\n"
            )
        },
    )
    assert _tools(index, "app.py", 14) == {("ops", "app.py", "app.run_shell")}
    assert _tools(index, "app.py", 15) == {
        ("crew", "app.py", "app.run_shell"),
        ("crew", "app.py", "app.summarize"),
    }


def test_agent_built_by_a_repo_function_and_self_attribute(tmp_path):
    index = _write(
        tmp_path,
        {
            "app.py": (
                "from langgraph.prebuilt import create_react_agent\n\n"
                "def run_shell(command: str):\n"
                "    return command\n\n"
                "def build_agent():\n"
                "    tools = [run_shell]\n"
                "    return create_react_agent(model, tools)\n\n"
                "class Bot:\n"
                "    def __init__(self):\n"
                "        self.agent = build_agent()\n\n"
                "    def ask(self, q):\n"
                "        return self.agent.invoke(q)\n"
            )
        },
    )
    assert _tools(index, "app.py", 15) == {("self.agent", "app.py", "app.run_shell")}


def test_guardrails_on_the_tool_and_the_agent_are_reported(tmp_path):
    index = _write(
        tmp_path,
        {
            "app.py": (
                "from agents import Agent, Runner, function_tool\n\n"
                "@function_tool(tool_input_guardrails=[allow])\n"
                "def run_shell(command: str):\n"
                "    return command\n\n"
                "ops = Agent(name='ops', tools=[run_shell], input_guardrails=[reject])\n\n"
                "def ask(q):\n"
                "    return Runner.run_sync(ops, q)\n"
            )
        },
    )
    mod = index.module("app.py")
    (call,) = [node for _, _, node in index.tables(mod).calls if node.lineno == 10]
    (reg,) = index.registrations(mod, call)
    assert (reg.agent, reg.tool_qualname) == ("ops", "app.run_shell")
    assert reg.guardrail == "input_guardrails, tool_input_guardrails"


def test_entry_call_is_the_model_call_around_the_prompt(tmp_path):
    index = _write(
        tmp_path,
        {
            "app.py": (
                "def ask(q):\n"
                "    return agent.invoke({'messages': [HumanMessage(content=str(q))]})\n"
            )
        },
    )
    mod = index.module("app.py")
    line = "    return agent.invoke({'messages': [HumanMessage(content=str(q))]})"
    sink = FlowStep(file="app.py", line=2, column=line.index("{") + 1, snippet="{...}", kind="sink")
    call = index.entry_call(mod, sink)
    assert call is not None and call.func.attr == "invoke"
    inner = FlowStep(
        file="app.py", line=2, column=line.index("str(q)") + 1, snippet="q", kind="sink"
    )
    assert index.entry_call(mod, inner).func.attr == "invoke"


# ── Joining the halves ──────────────────────────────────────────────────

APP = (
    "import os\n"
    "from flask import request\n"
    "from openai import OpenAI\n"
    "client = OpenAI()\n"
    "def ask():\n"
    '    q = request.args["q"]\n'
    '    reply = client.chat.completions.create(model="gpt-4o", messages=[{"content": q}])\n'
    "    os.system(reply.choices[0].message.content)\n"
)
LINE7 = APP.splitlines()[6]


def _step(line: int, column: int, snippet: str, kind: str) -> FlowStep:
    return FlowStep(file="app.py", line=line, column=column, snippet=snippet, kind=kind)


def _prompt_finding() -> Finding:
    return Finding(
        rule="py-agent-trust-boundary.http_input",
        cwe="CWE-1427",
        base_severity=Severity.critical,
        evidence_tier="taint-flow",
        source_kind=SourceKind.http_input,
        flow=[
            _step(6, 9, "request.args", "source"),
            _step(7, LINE7.index("[{") + 1, '[{"content": q}]', "sink"),
        ],
        message="prompt",
    )


def _reply_finding(base: Severity = Severity.critical) -> Finding:
    return Finding(
        rule="py-command-injection.llm_output",
        cwe="CWE-78",
        base_severity=base,
        evidence_tier="taint-flow",
        source_kind=SourceKind.llm_output,
        flow=[
            _step(7, 13, "client.chat.completions.create(...)", "source"),
            _step(7, 5, "reply", "propagate"),
            _step(8, 15, "reply.choices[0].message.content", "sink"),
        ],
        message="command",
    )


def _link(tmp_path, findings):
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    return agents.link(tmp_path, load_rules(), findings, ["app.py"], [], set(), 60)[0]


def test_prompt_flow_alone_is_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(crossfile, "privileged", lambda *a, **k: pytest.fail("no tools to ask"))
    assert _link(tmp_path, [_prompt_finding()]) == []


def test_reply_to_a_sink_joins_the_prompt_flow(tmp_path):
    reply = _reply_finding()
    out = _link(tmp_path, [_prompt_finding(), reply])
    assert [f.rule for f in out] == [reply.rule, "py-agent-trust-boundary.http_input"]
    f = out[1]
    assert f.cwe == "CWE-1427"
    assert f.source_kind == SourceKind.http_input
    assert [s.kind for s in f.flow] == ["source", "propagate", "propagate", "propagate", "sink"]
    assert [s.note for s in f.flow] == [
        None,
        agents._PROMPT_NOTE,
        "the model's reply",
        None,
        None,
    ]
    assert f.flow[-1].line == 8
    assert [a.kind for a in f.assumptions] == ["model-follows-injection"]
    assert (f.base_severity, f.severity) == (Severity.critical, Severity.high)
    assert f.id != reply.id


def test_base_severity_never_exceeds_the_privileged_action(tmp_path):
    out = _link(tmp_path, [_prompt_finding(), _reply_finding(Severity.high)])
    assert (out[1].base_severity, out[1].severity) == (Severity.high, Severity.medium)


def test_reply_from_another_call_does_not_count(tmp_path):
    reply = _reply_finding()
    other = reply.model_copy(update={"flow": [_step(4, 10, "OpenAI()", "source"), *reply.flow[1:]]})
    assert [f.rule for f in _link(tmp_path, [_prompt_finding(), other])] == [reply.rule]


def test_every_spec_sink_callee_is_an_entry():
    """entry_call finds the model call around a prompt sink by callee name, so every
    sink pattern of the class spec must name one of _ENTRY."""
    cls = next(c for c in load_rules().classes if c.id == agents.CLASS_ID)
    callees = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "pattern":
                    callees.add(re.search(r"([A-Za-z_]\w*)\(", value).group(1))
                elif key != "metavariable-pattern":  # names a client constructor
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for sink in cls.sinks:
        walk(sink.opengrep)
    assert callees and callees <= agents._ENTRY


TOOL_APP = (
    "import os\n"
    "from flask import request\n"
    "from agents import Agent, Runner, function_tool\n\n"
    "@function_tool(tool_input_guardrails=[allow])\n"
    "def run_shell(command: str):\n"
    "    os.system(command)\n\n"
    "ops = Agent(name='ops', tools=[run_shell])\n\n"
    "def ask():\n"
    "    return Runner.run_sync(ops, request.args['q'])\n"
)


def test_registered_privileged_tool_joins_the_prompt_flow(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text(TOOL_APP, encoding="utf-8")
    rules = load_rules()
    ssrf = next(c for c in rules.classes if c.id == "py-ssrf")  # base high, not critical
    chain = [_step(6, 15, "command", "source"), _step(7, 15, "command", "sink")]
    asked = {}

    def privileged(root, ruleset, edges, opaque, timeout, funcs, classes):
        asked["funcs"] = funcs
        return {("app.py", "app.run_shell"): (ssrf, chain, [])}, 2

    monkeypatch.setattr(crossfile, "privileged", privileged)
    prompt = _prompt_finding().model_copy(
        update={
            "flow": [
                _step(12, 28, "request.args", "source"),
                _step(12, 28, "request.args['q']", "sink"),
            ]
        }
    )
    found, bounds = agents.link(tmp_path, rules, [prompt], ["app.py"], [], set(), 60)
    assert asked["funcs"] == {("app.py", "app.run_shell")}
    assert bounds == 2
    (f,) = found
    assert [s.note for s in f.flow] == [
        None,
        agents._PROMPT_NOTE,
        "registered as a tool of ops",
        "tool argument chosen by the model",
        None,
    ]
    assert [(s.line, s.kind) for s in f.flow][-3:] == [
        (9, "propagate"),
        (6, "propagate"),
        (7, "sink"),
    ]
    assert [(a.kind, a.line) for a in f.assumptions] == [
        ("guardrail-not-checked", 9),
        ("model-follows-injection", 12),
    ]
    assert (f.base_severity, f.severity) == (Severity.high, Severity.low)


# ── The store-sourced case, end to end ──────────────────────────────────


def _expected(case: str) -> set[tuple[str, int, str]]:
    marks = set()
    for f in sorted((FIXTURES / case).rglob("*.py")):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = EXPECT.search(line)
            if m:
                marks.add((f.relative_to(FIXTURES / case).as_posix(), n, m.group(1)))
    return marks


@needs_engines
def test_poisoned_vector_store_reaches_a_code_tool_through_the_prompt():
    result = scan(FIXTURES / "langgraph_vector_exec", load_rules())
    found = [f for f in result.findings if f.rule.startswith(agents.PREFIX)]
    assert {(f.sink.file, f.sink.line, f.source_kind.value) for f in found} == _expected(
        "langgraph_vector_exec"
    )
    (f,) = found
    assert f.rule == "py-agent-trust-boundary.store"
    assert f.severity == Severity.high
    assert [a.kind for a in f.assumptions] == ["model-follows-injection"]
    notes = [(s.file, s.note) for s in f.flow if s.note]
    assert notes == [
        ("app/ingest.py", "stored in langchain-vectorstore docs[*]"),
        ("app/graph.py", "read back from langchain-vectorstore docs[*]"),
        ("app/graph.py", agents._PROMPT_NOTE),
        ("app/graph.py", "registered as a tool of llm"),
        ("app/exec_tools.py", "tool argument chosen by the model"),
    ]
    assert f.flow[0].kind == StepKind.source
    assert f.flow[-1].kind == StepKind.sink
    assert all(s.kind == StepKind.propagate for s in f.flow[1:-1])


# ── TypeScript and JavaScript, end to end ───────────────────────────────


def _have_node() -> bool:
    try:
        find_node()
    except ResolverError:
        return False
    return True


needs_ts_engines = pytest.mark.skipif(
    opengrep.find_opengrep() is None or not _have_node(),
    reason="needs Opengrep and a Node runtime (set ROWAN2_NODE)",
)

TS_TOOL = (
    'import { tool } from "ai";\n'
    'import { exec } from "child_process";\n'
    'import { z } from "zod";\n\n'
    "export const bash = tool({\n"
    '  description: "Run a shell command",\n'
    "  inputSchema: z.object({ cmd: z.string() }),\n"
    "  execute: async ({ cmd }) => {\n"
    "    exec(cmd);\n"
    '    return "ok";\n'
    "  },\n"
    "});\n\n"
    "export const shout = tool({\n"
    '  description: "Upper-case some text",\n'
    "  inputSchema: z.object({ text: z.string() }),\n"
    "  execute: async ({ text }) => text.toUpperCase(),\n"
    "});\n"
)
TS_APP = (
    'import express from "express";\n'
    'import { generateText } from "ai";\n'
    'import { openai } from "@ai-sdk/openai";\n'
    'import { bash, shout } from "./tools";\n\n'
    "const app = express();\n"
    'app.get("/ask", async (req, res) => {\n'
    "  const { text } = await generateText({\n"
    '    model: openai("gpt-4o"),\n'
    "    prompt: String(req.query.q),\n"
    "    tools: { TOOLS },\n"
    "  });\n"
    "  res.send(text);\n"
    "});\n"
)


def _ts_scan(tmp_path: Path, tools: str, app: str = TS_APP) -> list[Finding]:
    (tmp_path / "tools.ts").write_text(TS_TOOL, encoding="utf-8")
    (tmp_path / "app.ts").write_text(app.replace("TOOLS", tools), encoding="utf-8")
    result = scan(tmp_path, load_rules())
    return [f for f in result.findings if f.rule.startswith(agents.TS_PREFIX)]


@needs_ts_engines
def test_ts_prompt_reaches_a_shell_tool_of_generate_text(tmp_path):
    (f,) = _ts_scan(tmp_path, "bash, shout")
    assert f.rule == "ts-agent-trust-boundary.http_input"
    assert f.cwe == "CWE-1427"
    assert [(s.file, s.note) for s in f.flow if s.note] == [
        ("app.ts", agents._PROMPT_NOTE),
        ("app.ts", "registered as a tool of generateText"),
        ("tools.ts", "tool argument chosen by the model"),
    ]
    assert (f.sink.file, f.sink.line) == ("tools.ts", 9)
    assert [a.kind for a in f.assumptions] == ["model-follows-injection"]


@needs_ts_engines
def test_ts_prompt_flow_with_only_a_read_only_tool_is_dropped(tmp_path):
    assert _ts_scan(tmp_path, "shout") == []


@needs_ts_engines
def test_ts_model_reply_to_exec_joins_the_prompt_flow(tmp_path):
    app = 'import { execSync } from "child_process";\n' + TS_APP.replace(
        "res.send(text)", "execSync(text)"
    )
    (f,) = _ts_scan(tmp_path, "shout", app)
    assert [(s.file, s.note) for s in f.flow if s.note] == [
        ("app.ts", agents._PROMPT_NOTE),
        ("app.ts", "the model's reply"),
    ]
    assert (f.sink.file, f.sink.line) == ("app.ts", 14)
