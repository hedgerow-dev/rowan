import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { DiskService, SafeDiskService } from "./service.js";

const server = new McpServer({ name: "disk", version: "1.0.0" });
const shell = new DiskService("/srv");
const safe = new SafeDiskService("/srv");

server.tool("disk_usage", { dir: z.string() }, async ({ dir }) => {
  return { content: [{ type: "text", text: shell.usage(dir) }] };
});

server.tool("disk_usage_safe", { dir: z.string() }, async ({ dir }) => {
  return { content: [{ type: "text", text: safe.usage(dir) }] };
});
