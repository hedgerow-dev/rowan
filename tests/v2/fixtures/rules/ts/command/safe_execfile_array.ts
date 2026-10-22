// Argument arrays without a shell: the input is one argv entry.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import express from "express";
import { execFile, execFileSync, spawn } from "child_process";
import { promisify } from "util";
import { z } from "zod";

const execFileAsync = promisify(execFile);
const server = new McpServer({ name: "git", version: "1.0.0" });
const app = express();

server.tool("git_log", { ref: z.string() }, async ({ ref }) => {
  const out = execFileSync("git", ["log", "--oneline", "--", ref]).toString();
  return { content: [{ type: "text", text: out }] };
});

server.tool("user_info", { username: z.string() }, async ({ username }) => {
  const { stdout } = await execFileAsync("id", [username]);
  return { content: [{ type: "text", text: stdout }] };
});

app.get("/ping", (req, res) => {
  const child = spawn("ping", ["-c", "1", String(req.query.host)]);
  child.stdout.pipe(res);
});
