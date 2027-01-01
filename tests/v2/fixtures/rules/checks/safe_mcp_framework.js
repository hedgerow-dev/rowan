// Framework MCP HTTP routes protected by DNS rebinding protection, Origin check,
// restrictive CORS, or Authorization header check (ts-mcp-http-no-origin-check).
import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const ALLOWED = new Set(["http://localhost:3000"]);

export function startDnsRebindingProtected(getMcpServer, port) {
  const app = express();
  app.post("/mcp", async (req, res) => {
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableDnsRebindingProtection: true,
      allowedHosts: ["127.0.0.1", "localhost"],
    });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

export function startOriginCheckedInline(getMcpServer, port) {
  const app = express();
  app.post("/mcp", async (req, res) => {
    if (req.headers.origin && !ALLOWED.has(req.headers.origin)) return res.status(403).end();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

export function startCorsProtected(getMcpServer, port) {
  const app = express();
  app.use(cors({ origin: "http://localhost:3000" }));
  app.post("/mcp", async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

export function startOriginMiddleware(getMcpServer, validateOrigin, port) {
  const app = express();
  app.post("/mcp", validateOrigin(["127.0.0.1"]), async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

export function startAuthHeaderChecked(getMcpServer, port, apiKey) {
  const app = express();
  app.post("/mcp", async (req, res) => {
    if (req.headers.authorization !== `Bearer ${apiKey}`) return res.status(401).end();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

export function startSiblingBearerMiddleware(getMcpServer, port, bearerAuthMiddleware) {
  const app = express();
  app.use("/mcp", bearerAuthMiddleware);
  app.post("/mcp", async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}

export function startMcpExpressAppHelper(getMcpServer, port, createMcpExpressApp) {
  const app = createMcpExpressApp({ host: "127.0.0.1", allowedHosts: ["127.0.0.1"] });
  app.post("/mcp", async (req, res) => {
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await getMcpServer().connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  app.listen(port, "127.0.0.1");
}
