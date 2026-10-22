import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { exec, execSync, spawn } from "child_process";
import { promisify } from "util";
import { z } from "zod";

const execAsync = promisify(exec);
const server = new McpServer({ name: "git", version: "1.0.0" });
const lowlevel = new Server({ name: "ops", version: "1.0.0" }, { capabilities: { tools: {} } });

server.tool("git_log", { ref: z.string() }, async ({ ref }) => {
  const out = execSync(`git log --oneline ${ref}`).toString(); // expect: tool_param
  return { content: [{ type: "text", text: out }] };
});

server.registerTool(
  "user_info",
  { description: "Look a user up", inputSchema: { username: z.string() } },
  async (args) => {
    const { stdout } = await execAsync(`id ${args.username}`); // expect: tool_param
    return { content: [{ type: "text", text: stdout }] };
  },
);

server.tool("list", { dir: z.string() }, async ({ dir }: { dir: string }) => {
  const child = spawn(`ls ${dir}`, [], { shell: true }); // expect: tool_param
  return { content: [{ type: "text", text: String(child.pid) }] };
});

lowlevel.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  if (name === "disk_usage") {
    const out = execSync(`du -sh ${String(args?.dir)}`).toString(); // expect: tool_param
    return { content: [{ type: "text", text: out }] };
  }
  throw new Error(`unknown tool ${name}`);
});
