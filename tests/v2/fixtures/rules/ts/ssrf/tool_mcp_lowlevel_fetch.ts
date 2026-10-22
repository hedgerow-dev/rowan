import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "web", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const url = String(request.params.arguments?.url);
  const response = await fetch(url); // expect: tool_param
  return { content: [{ type: "text", text: await response.text() }] };
});
