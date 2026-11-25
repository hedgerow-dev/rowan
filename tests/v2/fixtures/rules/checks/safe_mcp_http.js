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
