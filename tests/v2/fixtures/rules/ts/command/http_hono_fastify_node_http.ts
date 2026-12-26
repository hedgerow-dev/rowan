import { Hono } from "hono";
import Fastify from "fastify";
import http from "node:http";
import { exec } from "child_process";

const hono = new Hono();
hono.get("/run", (c) => {
  const cmd = c.req.query("cmd") ?? "";
  exec(cmd); // expect: http_input
  return c.text("ok");
});

hono.post("/exec", async (c) => {
  const body = await c.req.json();
  exec(body.cmd); // expect: http_input
  return c.text("ok");
});

const fastify = Fastify();
fastify.route({
  method: "GET",
  url: "/cmd",
  handler: (req, reply) => {
    exec(String(req.query.cmd)); // expect: http_input
    reply.send("ok");
  },
});

const server = http.createServer((req, res) => {
  exec(req.url ?? ""); // expect: http_input
  res.end("ok");
});
server.listen(3000);
