import express from "express";
import { loadPyodide } from "pyodide";
import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";

const app = express();

app.post("/analyze", async (req, res) => {
  const pyodide = await loadPyodide();
  const code = String(req.body.code);
  const result = await pyodide.runPythonAsync(code); // expect: http_input
  res.json({ result });
});

app.get("/sync", async (req, res) => {
  const pyodide = await loadPyodide();
  const expr = String(req.query.expr);
  const result = pyodide.runPython(expr); // expect: http_input
  res.json({ result });
});

app.get("/then", (req, res) => {
  const expr = String(req.query.expr);
  loadPyodide().then((py) => res.json({ result: py.runPythonAsync(expr) })); // expect: http_input
});

export async function runDynamic(req: express.Request) {
  const { loadPyodide: lp } = await import("pyodide");
  const py = await lp();
  return py.runPythonAsync(String(req.query.code)); // expect: http_input
}

export async function runAgentQuery(question: string) {
  const pyodide = await loadPyodide();
  const { text } = await generateText({
    model: openai("gpt-4o-mini"),
    prompt: question,
  });
  return pyodide.runPythonAsync(text); // expect: llm_output
}
