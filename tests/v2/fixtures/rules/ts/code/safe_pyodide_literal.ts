import express from "express";
import { loadPyodide } from "pyodide";

const app = express();

app.get("/health", async (_req, res) => {
  const pyodide = await loadPyodide();
  const out = await pyodide.runPythonAsync("1 + 1");
  res.json({ out });
});

// Unrelated receiver with runPythonAsync in a file that also imports pyodide.
export function unrelated(
  req: express.Request,
  runner: { runPythonAsync: (s: string) => Promise<unknown> },
) {
  return runner.runPythonAsync(String(req.body.code));
}
