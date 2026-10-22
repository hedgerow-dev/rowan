import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import * as fs from "fs/promises";
import { readFileSync } from "fs";
import { z } from "zod";

const server = new McpServer({ name: "files", version: "1.0.0" });
const lowlevel = new Server({ name: "notes", version: "1.0.0" }, { capabilities: { tools: {} } });

server.tool("read_file", { path: z.string() }, async ({ path }) => {
  const text = await fs.readFile(path, "utf8"); // expect: tool_param
  return { content: [{ type: "text", text }] };
});

server.registerTool(
  "list_dir",
  { description: "List a directory", inputSchema: { dir: z.string() } },
  async ({ dir }: { dir: string }) => {
    const names = await fs.readdir(dir); // expect: tool_param
    return { content: [{ type: "text", text: names.join("\n") }] };
  },
);

lowlevel.setRequestHandler(CallToolRequestSchema, async (request) => {
  const args = request.params.arguments ?? {};
  const text = readFileSync(String(args.path), "utf8"); // expect: tool_param
  return { content: [{ type: "text", text }] };
});
