// Lookalikes: RegExp.exec, a database .query, a non-MCP .tool, and request
// fields on an object that is not a request.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync } from "child_process";
import { z } from "zod";

const server = new McpServer({ name: "x", version: "1.0.0" });
const VERSION = /^v(\d+)/;

server.tool("version", { tag: z.string() }, async ({ tag }) => {
  const m = VERSION.exec(tag); // RegExp.prototype.exec is not child_process.exec
  return { content: [{ type: "text", text: m ? m[1] : "" }] };
});

export function build(job: { query: string; body: string }) {
  // `job` is not a request: no handler registration, no request type, no (req, res) pair.
  return execSync("make " + job.query);
}

export function constant() {
  return execSync("uptime");
}
