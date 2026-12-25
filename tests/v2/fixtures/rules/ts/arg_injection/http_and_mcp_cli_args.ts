import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execFile, execFileSync, spawn } from "child_process";
import { execFile as nodeExecFile } from "node:child_process";
import { promisify } from "util";
import { z } from "zod";

const execFileAsync = promisify(nodeExecFile);
const server = new McpServer({ name: "cli", version: "1.0.0" });
const app = express();

function runKubectl(args: string[]) {
  return execFileSync("kubectl", args).toString(); // expect: http_input
}

app.get("/git", (req, res) => {
  const ref = String(req.query.ref);
  res.send(execFileSync("git", ["log", ref]).toString()); // expect: http_input
});

server.tool("curl_fetch", { url: z.string() }, async ({ url }) => {
  const { stdout } = await execFileAsync("curl", [url]); // expect: tool_param
  return { content: [{ type: "text", text: stdout }] };
});

app.get("/ssh", (req, res) => {
  const target = String(req.query.host);
  const child = spawn("ssh", [target, "uptime"]); // expect: http_input
  child.stdout.pipe(res);
});

app.get("/tar", (req, res) => {
  const archive = String(req.query.archive);
  execFile("tar", ["-xf", archive]); // expect: http_input
  res.end("ok");
});

app.get("/rsync", (req, res) => {
  const src = String(req.query.src);
  spawn("rsync", ["-av", src, "/tmp/out"]); // expect: http_input
  res.end("ok");
});

app.get("/find", (req, res) => {
  const flag = String(req.query.flag);
  execFileSync("find", [".", flag]); // expect: http_input
  res.end("ok");
});

app.get("/openssl", (req, res) => {
  const opt = String(req.query.opt);
  execFileSync("openssl", ["x509", opt]); // expect: http_input
  res.end("ok");
});

app.get("/var-args", (req, res) => {
  const resource = String(req.query.resource);
  const args = ["get", resource];
  res.send(execFileSync("kubectl", args).toString()); // expect: http_input
});

app.get("/helper", (req, res) => {
  const pod = String(req.query.pod);
  const args = ["describe", pod];
  res.send(runKubectl(args));
});

app.get("/var-before-terminator", (req, res) => {
  const ref = String(req.query.ref);
  const args = ["log", ref, "--", "README.md"];
  res.send(execFileSync("git", args).toString()); // expect: http_input
});

app.get("/var-reassigned", (req, res) => {
  const ref = String(req.query.ref);
  let args = ["log", "--", "README.md"];
  args = ["log", ref];
  res.send(execFileSync("git", args).toString()); // expect: http_input
});

app.get("/escaped-dash", (req, res) => {
  const ref = String(req.query.ref);
  res.send(execFileSync("git", ["log", `\x2d${ref}`]).toString()); // expect: http_input
});

app.get("/signed-number", (req, res) => {
  const n = Number(req.query.n);
  res.send(execFileSync("curl", [String(n)]).toString()); // expect: http_input
});
