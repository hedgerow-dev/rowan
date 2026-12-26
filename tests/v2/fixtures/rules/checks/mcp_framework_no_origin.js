// Framework MCP HTTP routes (Express, Hono) without enforcing Origin/Host checks
// (ts-mcp-http-no-origin-check).
import express from "express";
import cors from "cors";
import { Hono } from "hono";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";

function requireStaticKey() {
  return (_req, _res, next) => next();
}

export function startExpressMcp(getMcpServer, port) {
  const app = express();
  app.use(express.json());
  app.post( // expect: check
    "/mcp",
    requireStaticKey(),
    async (req, res) => {
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      const server = getMcpServer();
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    },
  );
  app.listen(port, "127.0.0.1");
}

export function startExpressSse(getMcpServer, port) {
  const app = express();
  const handleSse = async (_req, res) => {
    const transport = new SSEServerTransport("/messages", res);
    await getMcpServer().connect(transport);
  };
  app.get("/sse", handleSse); // expect: check
  app.listen(port, "127.0.0.1");
}

export function startExpressNamed3Arg(getMcpServer, port) {
  const app = express();
  function handleMcp(req, res, _next) {
    const transport = new StreamableHTTPServerTransport({
      enableDnsRebindingProtection: false,
    });
    getMcpServer().connect(transport);
    transport.handleRequest(req, res, req.body);
  }
  app.all("/api/mcp/", handleMcp); // expect: check
  app.listen(port, "127.0.0.1");
}

export function startBareCorsAndLog(getMcpServer, port) {
  const app = express();
  app.use(cors());
  app.post("/mcp", async (req, res) => { // expect: check
    console.log(req.headers.origin);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

export function startHonoMcp(getMcpServer) {
  const app = new Hono();
  function handleMcp(c) {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    getMcpServer().connect(transport);
    return c.text("ok");
  }
  app.post("/mcp", handleMcp); // expect: check
  return app;
}
