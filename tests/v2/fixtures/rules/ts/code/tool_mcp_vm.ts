import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as vm from "node:vm";
import { runInNewContext } from "vm";
import { z } from "zod";

const server = new McpServer({ name: "calc", version: "1.0.0" });

server.tool("evaluate", { code: z.string() }, async ({ code }) => {
  const value = vm.runInNewContext(code, { Math }); // expect: tool_param
  return { content: [{ type: "text", text: String(value) }] };
});

server.tool("script", { source: z.string() }, async ({ source }) => {
  const script = new vm.Script(source); // expect: tool_param
  return { content: [{ type: "text", text: String(script.runInThisContext()) }] };
});

server.tool("quick", { code: z.string() }, async (args) => {
  const value = runInNewContext(args.code, {}); // expect: tool_param
  return { content: [{ type: "text", text: String(value) }] };
});
