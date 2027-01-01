// A plain Node HTTP server answering MCP on /mcp or /sse that never reads the Origin header
// (ts-mcp-http-no-origin-check). Any web page the user opens can POST to it.
import { createServer } from "node:http";
import https from "node:https";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
void SSEServerTransport;

export function startHttp(handler, port) {
  const server = createServer((req, res) => { // expect: check
    if (req.method !== "POST" || req.url !== "/mcp") {
      res.writeHead(404).end();
      return;
    }
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => res.end(JSON.stringify(await handler(JSON.parse(body)))));
  });
  server.listen(port, "127.0.0.1");
}

export function startHttps(handler, port, tls) {
  https.createServer(tls, (req, res) => { // expect: check
    if (req.url === "/mcp") handler(req, res);
  }).listen(port, "127.0.0.1");
}

export function startNamedSse(handler, port) {
  const onReq = (req, res) => {
    if (req.url === "/sse") handler(req, res);
  };
  createServer(onReq).listen(port, "127.0.0.1"); // expect: check
}

export function startFunctionDecl(handler, port) {
  function onMcp(req, res) {
    if (req.url === "/mcp") handler(req, res);
  }
  createServer(onMcp).listen(port, "127.0.0.1"); // expect: check
}

export function startOnRequestListener(handler, port) {
  const srv = createServer();
  srv.on("request", (req, res) => { // expect: check
    if (req.url === "/sse") handler(req, res);
  });
  srv.listen(port, "127.0.0.1");
}
