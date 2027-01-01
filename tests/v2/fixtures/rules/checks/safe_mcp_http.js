// MCP over plain Node HTTP with an Origin check or a token (ts-mcp-http-no-origin-check).
import http from "node:http";

const ALLOWED = new Set(["http://localhost:3000"]);

export function startChecked(handler, port) {
  http.createServer((req, res) => {
    const origin = req.headers.origin;
    if (origin && !ALLOWED.has(origin)) return res.writeHead(403).end();
    if (req.url === "/mcp") handler(req, res);
  }).listen(port, "127.0.0.1");
}

export function startWithToken(handler, port, token) {
  http.createServer((req, res) => {
    if (req.headers.authorization !== `Bearer ${token}`) return res.writeHead(401).end();
    if (req.url === "/mcp") handler(req, res);
  }).listen(port, "127.0.0.1");
}

export function startOther(handler, port) {
  http.createServer((req, res) => {
    if (req.url === "/health") res.end("ok");
  }).listen(port);
}

export function startNamedChecked(handler, port) {
  const onReq = (req, res) => {
    if (!ALLOWED.has(req.headers.origin)) return res.writeHead(403).end();
    if (req.url === "/mcp") handler(req, res);
  };
  http.createServer(onReq).listen(port, "127.0.0.1");
}

export function startFunctionDeclChecked(handler, port) {
  function onMcp(req, res) {
    if (!ALLOWED.has(req.headers.origin)) return res.writeHead(403).end();
    if (req.url === "/mcp") handler(req, res);
  }
  http.createServer(onMcp).listen(port, "127.0.0.1");
}

export function startPlainNonMcpSse(port) {
  http.createServer((req, res) => {
    if (req.url === "/sse") {
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.write("data: reload\n\n");
    }
  }).listen(port, "127.0.0.1");
}

export function startOnRequestChecked(handler, port) {
  const srv = http.createServer();
  srv.on("request", (req, res) => {
    if (!ALLOWED.has(req.headers.origin)) return res.writeHead(403).end();
    if (req.url === "/mcp") handler(req, res);
  });
  srv.listen(port, "127.0.0.1");
}
