import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { compile } from "handlebars";
import { z } from "zod";

const server = new McpServer({ name: "mailer", version: "1.0.0" });

server.tool("render_email", { layout: z.string() }, async ({ layout }) => {
  const html = compile(layout)({ name: "Ada" }); // expect: tool_param
  return { content: [{ type: "text", text: html }] };
});
