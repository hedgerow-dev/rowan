// A plain Node HTTP server answering MCP on /mcp that never reads the Origin header
// (ts-mcp-http-no-origin-check). Any web page the user opens can POST to it.
import { createServer } from "node:http";
import https from "node:https";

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
