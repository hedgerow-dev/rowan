import express from "express";
import { execFileSync, spawn } from "child_process";
import { spawn as nodeSpawn } from "node:child_process";
import { execFile } from "node:child_process";
import { promisify } from "util";

const execFileAsync = promisify(execFile);
const app = express();

app.get("/spawn", (req, res) => {
  const prog = String(req.query.prog);
  const child = spawn(prog, ["--version"]); // expect: http_input
  child.stdout.pipe(res);
});

app.get("/exec-file-sync", (req, res) => {
  const bin = String(req.query.bin);
  const out = execFileSync(bin, ["--help"]).toString(); // expect: http_input
  res.send(out);
});

app.get("/node-spawn", (req, res) => {
  const prog = String(req.query.cmd);
  nodeSpawn(prog, []); // expect: http_input
  res.end("ok");
});

app.get("/promisified", async (req, res) => {
  const bin = String(req.query.tool);
  const { stdout } = await execFileAsync(bin, ["-v"]); // expect: http_input
  res.send(stdout);
});
