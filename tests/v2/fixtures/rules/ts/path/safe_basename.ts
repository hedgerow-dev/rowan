// path.basename keeps only the last component.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import crypto from "crypto";
import express from "express";
import * as fs from "fs/promises";
import path from "path";
import { basename } from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "files", version: "1.0.0" });
const app = express();

server.tool("read_file", { name: z.string() }, async ({ name }) => {
  const text = await fs.readFile(path.join("/data", path.basename(name)), "utf8");
  return { content: [{ type: "text", text }] };
});

app.get("/download", (req, res) => {
  res.sendFile(path.join("/srv/files", basename(String(req.query.name))));
});

app.get("/hashed", async (req, res) => {
  const hex = crypto.createHash("md5").update(String(req.query.key)).digest("hex");
  const b64u = crypto.createHash("sha256").update(String(req.query.key)).digest("base64url");
  res.send(await fs.readFile(path.join("/srv/cache", hex, b64u), "utf8"));
});
