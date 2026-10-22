import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import knex from "knex";
import postgres from "postgres";
import { z } from "zod";

const db = knex({ client: "pg" });
const sql = postgres();
const server = new McpServer({ name: "sql", version: "1.0.0" });

server.tool("run_sql", { query: z.string() }, async ({ query }) => {
  const rows = await db.raw(query); // expect: tool_param
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});

server.tool("find", { column: z.string(), value: z.string() }, async ({ column, value }) => {
  const rows = await db("items").whereRaw(`${column} = ?`, [value]); // expect: tool_param
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});

server.tool("unsafe", { query: z.string() }, async (args) => {
  const rows = await sql.unsafe(args.query); // expect: tool_param
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});
